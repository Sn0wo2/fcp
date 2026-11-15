#![cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "windows",
            any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
        )
    )),
    allow(dead_code)
)]

mod fake_tcp;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
mod bsd;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
mod unsupported;
#[cfg(all(
    target_os = "windows",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
mod windows;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
pub(crate) use self::unsupported::{Listener, connect};

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
use self::bsd::open_wire;
#[cfg(any(target_os = "linux", target_os = "android"))]
use self::linux::open_wire;
#[cfg(all(
    target_os = "windows",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
use self::windows::open_wire;

use std::{
    collections::{HashMap, HashSet},
    io,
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
    task::{JoinHandle, spawn_blocking},
    time::{MissedTickBehavior, interval},
};
use tracing::{debug, trace};

use crate::transport::{
    BoxDatagram, DatagramPipe, DatagramRecv, DatagramSend, DatagramShutdown, DgRecv,
};
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
))]
use crate::{
    DEFAULT_PATH_MTU,
    utils::{mtu_of, route_mtu, wildcard},
};
use fake_tcp::{
    ACK, EstablishedClient, FIN, PSH, RST, SYN, Segment, ServerSession, WINDOW, unknown_reset,
};

pub(crate) trait Wire: std::fmt::Debug + Send + Sync + 'static {
    fn send_packet(&self, packet: &[u8], dst: SocketAddr) -> io::Result<()>;

    fn recv_segment(&self) -> Option<Segment>;

    fn stop(&self);
}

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
    mss: u16,
    wire: Arc<dyn Wire>,
) -> Result<BoxDatagram> {
    let isn = random();
    let (segments_tx, mut segments_rx) = mpsc::channel(64);
    let capture = spawn_blocking({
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
    let syn = fake_tcp::build_packet(local, address, isn, 0, SYN, WINDOW, mss, &[])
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
                wire_guard.stop();
                drop(segments_rx);
                drop(capture.await);
                bail!("FCP handshake failed: no SYN-ACK after 3 attempts");
            }
            wire.send_packet(&syn, address)
                .context("FCP handshake send failed")?;
            continue;
        };
        let Some(segment) = received else {
            wire_guard.stop();
            drop(segments_rx);
            drop(capture.await);
            bail!("FCP handshake aborted: capture stopped");
        };
        if segment.src != address || segment.dst != local {
            trace!(src = %segment.src, dst = %segment.dst, "FCP handshake dropped foreign segment");
            continue;
        }
        if segment.flags & RST != 0 {
            wire_guard.stop();
            drop(segments_rx);
            drop(capture.await);
            bail!("FCP handshake refused by peer");
        }
        if segment.flags & (SYN | ACK) == (SYN | ACK) && segment.ack_num == isn.wrapping_add(1) {
            break EstablishedClient {
                snd_nxt: isn.wrapping_add(1),
                rcv_nxt: segment.seq.wrapping_add(1),
                mss,
            };
        }
    };

    let ack = fake_tcp::build_packet(
        local,
        address,
        established.snd_nxt,
        established.rcv_nxt,
        ACK,
        WINDOW,
        established.mss,
        &[],
    )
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
                if segment.src != address || segment.dst != local {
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
                let (snd_nxt, ack_num, mss) = {
                    let mut flow = flow.lock();
                    let ack_num = flow.observe(segment.seq, segment.payload.len());
                    (flow.snd_nxt, ack_num, flow.mss)
                };
                recv.push(segment.payload);
                send_control(
                    &wire,
                    local,
                    address,
                    (snd_nxt, ack_num),
                    ACK,
                    mss,
                    "FCP pump ack",
                );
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
                let (snd_nxt, ack_num, mss) = {
                    let flow = flow.lock();
                    (flow.snd_nxt, flow.rcv_nxt, flow.mss)
                };
                send_control(
                    &wire,
                    local,
                    address,
                    (snd_nxt, ack_num),
                    ACK,
                    mss,
                    "FCP keepalive",
                );
            }
        }
    });
    wire_guard.0 = None;
    Ok(Box::new(FakeTcpPipe {
        wire,
        flow,
        recv,
        local,
        remote: address,
    }))
}

struct FakeTcpPipe {
    wire: Arc<dyn Wire>,
    flow: Arc<Mutex<EstablishedClient>>,
    recv: DgRecv,
    local: SocketAddr,
    remote: SocketAddr,
}

impl DatagramPipe for FakeTcpPipe {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_> {
        let wire = self.wire.clone();
        let flow = self.flow.clone();
        let (local, remote) = (self.local, self.remote);
        Box::pin(async move {
            let (seq, ack_num, mss) = {
                let mut flow = flow.lock();
                let seq = flow.send_data(data.len());
                (seq, flow.rcv_nxt, flow.mss)
            };
            let packet =
                fake_tcp::build_packet(local, remote, seq, ack_num, PSH | ACK, WINDOW, mss, &data)?;
            wire.send_packet(&packet, remote)?;
            Ok(())
        })
    }

    fn recv(&mut self) -> DatagramRecv<'_> {
        let recv = self.recv.clone();
        Box::pin(async move { Ok(recv.recv().await) })
    }

    fn shutdown(&mut self) -> DatagramShutdown<'_> {
        let (snd_nxt, ack_num, mss) = {
            let flow = self.flow.lock();
            (flow.snd_nxt, flow.rcv_nxt, flow.mss)
        };
        send_control(
            &self.wire,
            self.local,
            self.remote,
            (snd_nxt, ack_num),
            RST | ACK,
            mss,
            "FCP reset",
        );
        self.recv.fin();
        self.wire.stop();
        Box::pin(async { Ok(()) })
    }
}

impl Drop for FakeTcpPipe {
    fn drop(&mut self) {
        self.recv.close();
        self.wire.stop();
    }
}

const REAP_INTERVAL: Duration = Duration::from_secs(10);

struct SessionEntry {
    flow: Arc<Mutex<ServerSession>>,
    recv: DgRecv,
}

struct PendingSession {
    flow: Arc<Mutex<ServerSession>>,
    recv: DgRecv,
    created: Instant,
}

#[derive(Default)]
struct ListenerState {
    sessions: HashMap<(SocketAddr, SocketAddr), SessionEntry>,
    pending: HashMap<(SocketAddr, SocketAddr), PendingSession>,
    local_ips: HashSet<IpAddr>,
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[derive(Debug)]
pub(crate) struct Listener {
    accept_rx: mpsc::Receiver<BoxDatagram>,
    _dispatcher: JoinHandle<()>,
    _reaper: JoinHandle<()>,
    wire: Arc<dyn Wire>,
    stopped: Arc<AtomicBool>,
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
))]
impl Listener {
    #[allow(clippy::single_call_fn, clippy::too_many_lines)]
    pub(crate) fn bind(address: SocketAddr, max_connections: usize) -> Result<Self> {
        let wire: Arc<dyn Wire> = Arc::new(open_wire(address)?);
        let listen_port = address.port();
        let (accept_tx, accept_rx) = mpsc::channel::<BoxDatagram>(max_connections);
        let state = Arc::new(Mutex::new(ListenerState::default()));
        let stopped = Arc::new(AtomicBool::new(false));
        let reaper = spawn_blocking({
            let wire = wire.clone();
            let state = Arc::clone(&state);
            let stopped = Arc::clone(&stopped);
            move || {
                while !stopped.load(Ordering::Relaxed) {
                    std::thread::sleep(REAP_INTERVAL);
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut state = state.lock();
                    state.sessions.retain(|&(peer, local), entry| {
                        let idle = entry.flow.lock().is_idle() || entry.recv.is_closed();
                        if idle {
                            let (snd_nxt, rcv_nxt, mss) = {
                                let flow = entry.flow.lock();
                                (flow.snd_nxt, flow.rcv_nxt, flow.mss)
                            };
                            send_control(
                                &wire,
                                SocketAddr::new(local.ip(), listen_port),
                                peer,
                                (snd_nxt, rcv_nxt),
                                RST | ACK,
                                mss,
                                "FCP listener reset",
                            );
                            entry.recv.close();
                        }
                        !idle
                    });
                    state.pending.retain(|&(peer, local), pending| {
                        if pending.created.elapsed() < REAP_INTERVAL {
                            return true;
                        }
                        let (snd_nxt, rcv_nxt, mss) = {
                            let flow = pending.flow.lock();
                            (flow.snd_nxt, flow.rcv_nxt, flow.mss)
                        };
                        send_control(
                            &wire,
                            SocketAddr::new(local.ip(), listen_port),
                            peer,
                            (snd_nxt, rcv_nxt),
                            RST | ACK,
                            mss,
                            "FCP listener reset",
                        );
                        false
                    });
                }
            }
        });
        let dispatcher = spawn_blocking({
            let wire = wire.clone();
            move || {
                while let Some(segment) = wire.recv_segment() {
                    let reply_src = segment.dst.ip();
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
                            state.local_ips.insert(reply_src);
                        }
                        let key = (segment.src, segment.dst);
                        if state
                            .sessions
                            .get(&key)
                            .is_some_and(|entry| entry.recv.is_closed())
                        {
                            state.sessions.remove(&key);
                        }
                        state.sessions.get_mut(&key).map(|entry| {
                            (
                                entry.flow.clone(),
                                entry.recv.clone(),
                                SocketAddr::new(reply_src, listen_port),
                            )
                        })
                    };
                    let Some((flow, recv, source)) = session else {
                        let key = (segment.src, segment.dst);
                        let source = SocketAddr::new(reply_src, listen_port);
                        if segment.flags & SYN != 0 {
                            let known = state.lock().pending.get(&key).map(|pending| {
                                let flow = pending.flow.lock();
                                (flow.snd_isn, flow.rcv_nxt, flow.mss)
                            });
                            if let Some((snd_isn, rcv_nxt, mss)) = known {
                                send_control(
                                    &wire,
                                    source,
                                    segment.src,
                                    (snd_isn, rcv_nxt),
                                    SYN | ACK,
                                    mss,
                                    "FCP listener syn-ack",
                                );
                                continue;
                            }
                            let mss =
                                fake_tcp::mss_for(route_mtu(segment.src), segment.src.is_ipv6());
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
                                    mss,
                                    "FCP listener reset",
                                );
                                continue;
                            }
                            let flow = Arc::new(Mutex::new(ServerSession::new(segment.seq, mss)));
                            let recv = DgRecv::new();
                            {
                                let flow = flow.lock();
                                send_control(
                                    &wire,
                                    source,
                                    segment.src,
                                    (flow.snd_isn, flow.rcv_nxt),
                                    SYN | ACK,
                                    mss,
                                    "FCP listener syn-ack",
                                );
                            }
                            state.lock().pending.insert(
                                key,
                                PendingSession {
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
                        if segment.flags & ACK != 0
                            && let Some(pending) = state.lock().pending.remove(&key)
                        {
                            let (snd_nxt, ack_num, mss) = {
                                let mut flow = pending.flow.lock();
                                let ack_num = flow.observe(segment.seq, segment.payload.len());
                                (flow.snd_nxt, ack_num, flow.mss)
                            };
                            if !segment.payload.is_empty() {
                                pending.recv.push(segment.payload);
                                send_control(
                                    &wire,
                                    source,
                                    segment.src,
                                    (snd_nxt, ack_num),
                                    ACK,
                                    mss,
                                    "FCP listener ack",
                                );
                            }
                            let pipe = ServerPipe {
                                wire: wire.clone(),
                                peer: segment.src,
                                source,
                                flow: pending.flow,
                                recv: pending.recv,
                            };
                            if accept_tx.try_send(Box::new(pipe)).is_err() {
                                trace!("FCP listener accept queue full");
                                send_control(
                                    &wire,
                                    source,
                                    segment.src,
                                    (0, segment.seq.wrapping_add(1)),
                                    RST | ACK,
                                    mss,
                                    "FCP listener reset",
                                );
                            }
                            continue;
                        }
                        if let Some((seq, ack_num, flags)) = unknown_reset(&segment) {
                            let mss = fake_tcp::mss_for(DEFAULT_PATH_MTU, segment.src.is_ipv6());
                            send_control(
                                &wire,
                                source,
                                segment.src,
                                (seq, ack_num),
                                flags,
                                mss,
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
                        let (snd_isn, rcv_nxt, mss) = {
                            let flow = flow.lock();
                            (flow.snd_isn, flow.rcv_nxt, flow.mss)
                        };
                        send_control(
                            &wire,
                            source,
                            segment.src,
                            (snd_isn, rcv_nxt),
                            SYN | ACK,
                            mss,
                            "FCP listener syn-ack",
                        );
                        continue;
                    }
                    if segment.flags & PSH != 0 || !segment.payload.is_empty() {
                        let (snd_nxt, ack_num, mss) = {
                            let mut flow = flow.lock();
                            let ack_num = flow.observe(segment.seq, segment.payload.len());
                            (flow.snd_nxt, ack_num, flow.mss)
                        };
                        recv.push(segment.payload);
                        send_control(
                            &wire,
                            source,
                            segment.src,
                            (snd_nxt, ack_num),
                            ACK,
                            mss,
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
            _dispatcher: dispatcher,
            _reaper: reaper,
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
    mss: u16,
    label: &str,
) {
    match fake_tcp::build_packet(source, peer, seq, ack_num, flags, WINDOW, mss, &[]) {
        Ok(packet) => {
            if let Err(error) = wire.send_packet(&packet, peer) {
                trace!(%error, "{label} send failed");
            }
        }
        Err(error) => trace!(%error, "{label} build failed"),
    }
}

struct ServerPipe {
    wire: Arc<dyn Wire>,
    peer: SocketAddr,
    source: SocketAddr,
    flow: Arc<Mutex<ServerSession>>,
    recv: DgRecv,
}

impl DatagramPipe for ServerPipe {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_> {
        let wire = self.wire.clone();
        let flow = self.flow.clone();
        let (source, peer) = (self.source, self.peer);
        Box::pin(async move {
            let (seq, ack_num, mss) = {
                let mut flow = flow.lock();
                let seq = flow.send_data(data.len());
                (seq, flow.rcv_nxt, flow.mss)
            };
            let packet =
                fake_tcp::build_packet(source, peer, seq, ack_num, PSH | ACK, WINDOW, mss, &data)?;
            wire.send_packet(&packet, peer)?;
            Ok(())
        })
    }

    fn recv(&mut self) -> DatagramRecv<'_> {
        let recv = self.recv.clone();
        Box::pin(async move { Ok(recv.recv().await) })
    }

    fn shutdown(&mut self) -> DatagramShutdown<'_> {
        let (snd_nxt, ack_num, mss) = {
            let flow = self.flow.lock();
            (flow.snd_nxt, flow.rcv_nxt, flow.mss)
        };
        send_control(
            &self.wire,
            self.source,
            self.peer,
            (snd_nxt, ack_num),
            RST | ACK,
            mss,
            "FCP reset",
        );
        self.recv.fin();
        Box::pin(async { Ok(()) })
    }
}

impl Drop for ServerPipe {
    fn drop(&mut self) {
        self.recv.close();
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
))]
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
    let mss = fake_tcp::mss_for(mtu_of(&socket).unwrap_or(DEFAULT_PATH_MTU), local.is_ipv6());
    #[cfg(all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let wire: Arc<dyn Wire> = Arc::new(spawn_blocking(move || open_wire(local)).await??);
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let wire: Arc<dyn Wire> = Arc::new(open_wire(SocketAddr::new(local.ip(), address.port()))?);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let wire: Arc<dyn Wire> = Arc::new(open_wire(local)?);
    connect_with(address, local, mss, wire).await
}
