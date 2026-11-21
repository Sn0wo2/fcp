pub(crate) mod fake_tcp;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use parking_lot::Mutex;
use rand::random;
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{MissedTickBehavior, interval},
};
use tracing::{debug, trace};

use crate::{
    platform::{Wire, open_wire},
    transport::{BoxDatagram, DatagramPipe, DatagramRecv, DatagramSend, DatagramShutdown, DgRecv},
    utils::wildcard,
};
use fake_tcp::{
    ACK, ACK_THRESHOLD, FIN, PSH, RST, SYN, Segment, Session, same_endpoint, unknown_reset,
};

struct WireStopGuard(Option<Arc<dyn Wire>>);

impl WireStopGuard {
    fn stop(&mut self) {
        if let Some(wire) = self.0.take() {
            wire.stop();
        }
    }
}

impl Drop for WireStopGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::single_call_fn)]
async fn connect_with(
    address: SocketAddr,
    local: SocketAddr,
    wire: Arc<dyn Wire>,
) -> Result<BoxDatagram> {
    let isn = random();
    let (segments_tx, mut segments_rx) = mpsc::channel(64);
    let _capture = spawn_blocking({
        let wire = wire.clone();
        move || {
            while let Some(segment) = wire.recv_segment() {
                if segments_tx.blocking_send(segment).is_err() {
                    break;
                }
            }
        }
    });
    let mut wire_guard = WireStopGuard(Some(wire.clone()));
    let syn = fake_tcp::build_packet(local, address, isn, 0, SYN, &[])
        .context("failed to build FCP SYN")?;

    wire.send_packet(&syn, address)
        .context("FCP handshake send failed")?;
    let mut attempts = 1;
    let mut retry = interval(Duration::from_millis(600));
    retry.set_missed_tick_behavior(MissedTickBehavior::Delay);
    retry.tick().await;
    let established = loop {
        let received = tokio::select! {
            received = segments_rx.recv() => Some(received),
            _ = retry.tick() => None,
        };
        let Some(received) = received else {
            attempts += 1;
            if attempts > 3 {
                bail!("FCP handshake failed: no SYN-ACK after 3 attempts");
            }
            wire.send_packet(&syn, address)
                .context("FCP handshake send failed")?;
            continue;
        };
        let Some(segment) = received else {
            bail!("FCP handshake aborted: capture stopped");
        };
        if !same_endpoint(segment.src, address) || !same_endpoint(segment.dst, local) {
            trace!(src = %segment.src, dst = %segment.dst, "FCP handshake dropped foreign segment");
            continue;
        }
        if segment.flags & RST != 0 {
            bail!("FCP handshake refused by peer");
        }
        if segment.flags & (SYN | ACK) == (SYN | ACK) && segment.ack_num == isn.wrapping_add(1) {
            break Session {
                snd_isn: isn,
                snd_nxt: isn.wrapping_add(1),
                rcv_nxt: segment.seq.wrapping_add(1),
                unacked: 0,
                last_rx: Instant::now(),
            };
        }
    };

    let (seq, ack_num) = established.controls();
    let ack = fake_tcp::build_packet(local, address, seq, ack_num, ACK, &[])
        .context("failed to build FCP handshake ACK")?;
    wire.send_packet(&ack, address)
        .context("FCP handshake send failed")?;

    let flow = Arc::new(Mutex::new(established));
    let recv = DgRecv::new();
    tokio::spawn({
        let flow = flow.clone();
        let recv = recv.clone();
        let wire = wire.clone();
        async move {
            while let Some(segment) = segments_rx.recv().await {
                if !same_endpoint(segment.src, address) || !same_endpoint(segment.dst, local) {
                    trace!(src = %segment.src, dst = %segment.dst, "FCP pump dropped foreign segment");
                    continue;
                }
                if segment.flags & (RST | FIN) != 0 {
                    debug!("FCP session reset by peer");
                    recv.close();
                    break;
                }
                if segment.flags & SYN != 0
                    || (segment.flags & PSH == 0 && segment.payload.is_empty())
                {
                    continue;
                }
                relay_data(&flow, &recv, &wire, local, address, segment, "FCP flow ack");
            }
            recv.close();
            wire.stop();
        }
    });
    tokio::spawn({
        let flow = flow.clone();
        let recv = recv.clone();
        let wire = wire.clone();
        async move {
            let mut ticker = interval(Duration::from_secs(20));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            while !recv.is_closed() {
                ticker.tick().await;
                if recv.is_closed() {
                    break;
                }
                let mut flow = flow.lock();
                send_control(&wire, local, address, flow.controls(), ACK, "FCP keepalive");
                flow.reset_unacked();
            }
        }
    });
    wire_guard.0 = None;
    Ok(Box::new(Pipe {
        wire,
        flow,
        recv,
        source: local,
        peer: address,
        owned_wire: true,
    }))
}

struct Pipe {
    wire: Arc<dyn Wire>,
    flow: Arc<Mutex<Session>>,
    recv: DgRecv,
    source: SocketAddr,
    peer: SocketAddr,
    owned_wire: bool,
}

impl DatagramPipe for Pipe {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_> {
        let wire = self.wire.clone();
        let flow = self.flow.clone();
        let (source, peer) = (self.source, self.peer);
        Box::pin(async move {
            let (seq, ack_num) = flow.lock().send_data(data.len());
            let packet = fake_tcp::build_packet(source, peer, seq, ack_num, PSH | ACK, &data)?;
            wire.send_packet(&packet, peer)?;
            Ok(())
        })
    }

    fn recv(&mut self) -> DatagramRecv<'_> {
        let recv = self.recv.clone();
        Box::pin(async move { Ok(recv.recv().await) })
    }

    fn shutdown(&mut self) -> DatagramShutdown<'_> {
        send_control(
            &self.wire,
            self.source,
            self.peer,
            self.flow.lock().controls(),
            RST | ACK,
            "FCP reset",
        );
        self.recv.fin();
        if self.owned_wire {
            self.wire.stop();
        }
        Box::pin(async { Ok(()) })
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.recv.close();
        if self.owned_wire {
            self.wire.stop();
        }
    }
}

struct SessionEntry {
    flow: Arc<Mutex<Session>>,
    recv: DgRecv,
    created: Instant,
}

#[derive(Default)]
struct ListenerState {
    sessions: HashMap<(SocketAddr, SocketAddr), SessionEntry>,
    pending: HashMap<(SocketAddr, SocketAddr), SessionEntry>,
    local_ips: HashSet<IpAddr>,
}

#[derive(Debug)]
pub(crate) struct Listener {
    accept_rx: mpsc::Receiver<BoxDatagram>,
    wire: Arc<dyn Wire>,
    stopped: Arc<AtomicBool>,
}

impl Listener {
    #[allow(clippy::single_call_fn, clippy::too_many_lines)]
    pub(crate) fn bind(address: SocketAddr, max_connections: usize) -> Result<Self> {
        let wire = open_wire(address, address)?;
        let listen_port = address.port();
        let (accept_tx, accept_rx) = mpsc::channel::<BoxDatagram>(max_connections);
        let state = Arc::new(Mutex::new(ListenerState::default()));
        let stopped = Arc::new(AtomicBool::new(false));
        spawn_blocking({
            let wire = wire.clone();
            let state = Arc::clone(&state);
            let stopped = Arc::clone(&stopped);
            move || {
                while !stopped.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(10));
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut state = state.lock();
                    state.sessions.retain(|&(peer, local), entry| {
                        let idle = entry.flow.lock().is_idle() || entry.recv.is_closed();
                        if idle {
                            send_control(
                                &wire,
                                SocketAddr::new(local.ip(), listen_port),
                                peer,
                                entry.flow.lock().controls(),
                                RST | ACK,
                                "FCP listener reset",
                            );
                            entry.recv.close();
                        }
                        !idle
                    });
                    state.pending.retain(|&(peer, local), pending| {
                        let stale = pending.created.elapsed() >= Duration::from_secs(10);
                        if stale {
                            send_control(
                                &wire,
                                SocketAddr::new(local.ip(), listen_port),
                                peer,
                                pending.flow.lock().controls(),
                                RST | ACK,
                                "FCP listener reset",
                            );
                        }
                        !stale
                    });
                }
            }
        });
        spawn_blocking({
            let wire = wire.clone();
            move || {
                while let Some(segment) = wire.recv_segment() {
                    let mut reply_src = segment.dst;
                    reply_src.set_port(listen_port);
                    let session = {
                        let mut state = state.lock();
                        if segment.src.port() == listen_port
                            && state.local_ips.contains(&segment.src.ip())
                        {
                            continue;
                        }
                        if segment.dst.port() != listen_port
                            || (!address.ip().is_unspecified() && segment.dst.ip() != address.ip())
                        {
                            trace!(dst = %segment.dst, "FCP listener dropped foreign segment");
                            continue;
                        }
                        if state.local_ips.len() < 32 {
                            state.local_ips.insert(reply_src.ip());
                        }
                        let key = (segment.src, segment.dst);
                        if state
                            .sessions
                            .get(&key)
                            .is_some_and(|entry| entry.recv.is_closed())
                        {
                            state.sessions.remove(&key);
                        }
                        state
                            .sessions
                            .get_mut(&key)
                            .map(|entry| (entry.flow.clone(), entry.recv.clone(), reply_src))
                    };
                    let Some((flow, recv, source)) = session else {
                        let key = (segment.src, segment.dst);
                        let source = reply_src;
                        if segment.flags & SYN != 0 {
                            if let Some(controls) = state
                                .lock()
                                .pending
                                .get(&key)
                                .map(|pending| pending.flow.lock().handshake())
                            {
                                send_control(
                                    &wire,
                                    source,
                                    segment.src,
                                    controls,
                                    SYN | ACK,
                                    "FCP listener syn-ack",
                                );
                                continue;
                            }
                            if accept_tx.capacity() == 0
                                || state.lock().pending.len() >= max_connections
                            {
                                trace!("FCP listener at capacity");
                                send_control(
                                    &wire,
                                    source,
                                    segment.src,
                                    (0, segment.seq.wrapping_add(1)),
                                    RST | ACK,
                                    "FCP listener reset",
                                );
                                continue;
                            }
                            let flow = Arc::new(Mutex::new(Session::new(segment.seq)));
                            let recv = DgRecv::new();
                            send_control(
                                &wire,
                                source,
                                segment.src,
                                flow.lock().handshake(),
                                SYN | ACK,
                                "FCP listener syn-ack",
                            );
                            state.lock().pending.insert(
                                key,
                                SessionEntry {
                                    flow,
                                    recv,
                                    created: Instant::now(),
                                },
                            );
                            continue;
                        }
                        if segment.flags & (RST | FIN) != 0 {
                            state.lock().pending.remove(&key);
                            continue;
                        }
                        if segment.flags & ACK != 0 {
                            let pending = {
                                let mut state = state.lock();
                                let validated = state.pending.get(&key).is_some_and(|pending| {
                                    pending.flow.lock().snd_nxt == segment.ack_num
                                });
                                if validated {
                                    state.pending.remove(&key)
                                } else {
                                    None
                                }
                            };
                            if let Some(pending) = pending {
                                pending
                                    .flow
                                    .lock()
                                    .observe(segment.seq, segment.payload.len());
                                if !segment.payload.is_empty() {
                                    pending.recv.push(segment.payload);
                                }
                                let pipe = Pipe {
                                    wire: wire.clone(),
                                    peer: segment.src,
                                    source,
                                    flow: Arc::clone(&pending.flow),
                                    recv: pending.recv.clone(),
                                    owned_wire: false,
                                };
                                if accept_tx.try_send(Box::new(pipe)).is_err() {
                                    trace!("FCP listener accept queue full");
                                    send_control(
                                        &wire,
                                        source,
                                        segment.src,
                                        (0, segment.seq.wrapping_add(1)),
                                        RST | ACK,
                                        "FCP listener reset",
                                    );
                                    continue;
                                }
                                state.lock().sessions.insert(key, pending);
                                continue;
                            }
                            if state.lock().pending.contains_key(&key) {
                                trace!(
                                    src = %segment.src,
                                    "FCP listener dropped ACK with stale acknowledgment"
                                );
                                continue;
                            }
                        }
                        if let Some((seq, ack_num, flags)) = unknown_reset(&segment) {
                            send_control(
                                &wire,
                                source,
                                segment.src,
                                (seq, ack_num),
                                flags,
                                "FCP listener reset",
                            );
                        } else {
                            trace!(src = %segment.src, "FCP listener dropped stray reset");
                        }
                        continue;
                    };
                    flow.lock().last_rx = Instant::now();
                    if segment.flags & (RST | FIN) != 0 {
                        recv.close();
                        state.lock().sessions.remove(&(segment.src, segment.dst));
                        continue;
                    }
                    if segment.flags & SYN != 0 {
                        send_control(
                            &wire,
                            source,
                            segment.src,
                            flow.lock().handshake(),
                            SYN | ACK,
                            "FCP listener syn-ack",
                        );
                        continue;
                    }
                    if segment.flags & PSH != 0 || !segment.payload.is_empty() {
                        relay_data(
                            &flow,
                            &recv,
                            &wire,
                            source,
                            segment.src,
                            segment,
                            "FCP listener ack",
                        );
                    }
                }
                let mut state = state.lock();
                for entry in state.sessions.values() {
                    entry.recv.close();
                }
                for pending in state.pending.values() {
                    pending.recv.close();
                }
                state.sessions.clear();
                state.pending.clear();
            }
        });
        Ok(Self {
            accept_rx,
            wire,
            stopped,
        })
    }

    pub(crate) async fn accept(&mut self) -> Result<BoxDatagram> {
        self.accept_rx.recv().await.context("FCP listener stopped")
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.wire.stop();
    }
}

fn send_control(
    wire: &Arc<dyn Wire>,
    source: SocketAddr,
    peer: SocketAddr,
    (seq, ack_num): (u32, u32),
    flags: u8,
    label: &str,
) {
    match fake_tcp::build_packet(source, peer, seq, ack_num, flags, &[]) {
        Ok(packet) => {
            if let Err(error) = wire.send_packet(&packet, peer) {
                trace!(%error, "{label} send failed");
            }
        }
        Err(error) => trace!(%error, "{label} build failed"),
    }
}

fn relay_data(
    flow: &Arc<Mutex<Session>>,
    recv: &DgRecv,
    wire: &Arc<dyn Wire>,
    source: SocketAddr,
    peer: SocketAddr,
    segment: Segment,
    label: &str,
) {
    let (snd_nxt, ack_num, unacked) = flow.lock().observe(segment.seq, segment.payload.len());
    if !segment.payload.is_empty() {
        recv.push(segment.payload);
    }
    if unacked >= ACK_THRESHOLD {
        send_control(wire, source, peer, (snd_nxt, ack_num), ACK, label);
        flow.lock().reset_unacked();
    }
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn connect(address: SocketAddr) -> Result<BoxDatagram> {
    let socket = std::net::UdpSocket::bind(wildcard(address))
        .context("failed to probe the FCP source endpoint")?;
    socket
        .connect(address)
        .context("failed to probe the FCP source endpoint")?;
    let local = socket
        .local_addr()
        .context("failed to probe the FCP source endpoint")?;
    let wire = spawn_blocking(move || open_wire(local, address)).await??;
    connect_with(address, local, wire).await
}
