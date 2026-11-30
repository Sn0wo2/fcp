pub(crate) mod fake_tcp;

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    thread,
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
    pipe::{Link, Pipe, Queue},
    platform::Wire,
    utils::wildcard,
};
use fake_tcp::{
    ACK, ACK_THRESHOLD, FIN, PSH, RST, SYN, Segment, Session, same_endpoint, unknown_reset,
};

pub(crate) struct Flow {
    wire: Arc<Wire>,
    source: SocketAddr,
    peer: SocketAddr,
    session: Mutex<Session>,
}

impl Flow {
    pub(crate) fn send(&self, data: &[u8]) -> io::Result<()> {
        let mut session = self.session.lock();
        let (seq, ack_num) = session.controls();
        let packet = fake_tcp::build_packet(self.source, self.peer, seq, ack_num, PSH | ACK, data)?;
        session.send_data(data.len());
        drop(session);
        self.wire.send_packet(&packet, self.peer)
    }

    pub(crate) fn control(&self, flags: u8) {
        let controls = {
            let mut session = self.session.lock();
            session.reset_unacked();
            if flags & SYN == 0 {
                session.controls()
            } else {
                session.handshake()
            }
        };
        send_control(&self.wire, self.source, self.peer, controls, flags);
    }

    fn relay(&self, queue: &Queue, segment: Segment) {
        let (_, _, unacked) = self
            .session
            .lock()
            .observe(segment.seq, segment.payload.len());
        if !segment.payload.is_empty() {
            queue.push(segment.payload);
        }
        if unacked >= ACK_THRESHOLD {
            self.control(ACK);
        }
    }
}

fn send_control(
    wire: &Wire,
    source: SocketAddr,
    peer: SocketAddr,
    (seq, ack_num): (u32, u32),
    flags: u8,
) {
    if let Err(error) = fake_tcp::build_packet(source, peer, seq, ack_num, flags, &[])
        .and_then(|packet| wire.send_packet(&packet, peer))
    {
        trace!(%error, %peer, flags, "FCP control segment failed");
    }
}

struct Capture {
    wire: Arc<Wire>,
    segments: mpsc::Receiver<Segment>,
}

impl Capture {
    fn new(wire: Wire) -> Result<Self> {
        let wire = Arc::new(wire);
        let (segments_tx, segments) = mpsc::channel(256);
        thread::Builder::new()
            .name("fcp-capture".to_owned())
            .spawn({
                let wire = wire.clone();
                move || wire.capture(|segment| segments_tx.blocking_send(segment).is_ok())
            })
            .context("failed to spawn the FCP capture thread")?;
        Ok(Self { wire, segments })
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.wire.stop();
    }
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn connect(address: SocketAddr) -> Result<Pipe> {
    let local = std::net::UdpSocket::bind(wildcard(address))
        .and_then(|probe| {
            probe.connect(address)?;
            probe.local_addr()
        })
        .context("failed to probe the FCP source endpoint")?;
    let mut capture = Capture::new(spawn_blocking(move || Wire::open(local, address)).await??)?;
    let isn = random();
    let syn = fake_tcp::build_packet(local, address, isn, 0, SYN, &[])
        .context("failed to build FCP SYN")?;
    let mut retry = interval(Duration::from_millis(600));
    retry.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut attempts = 0;
    let session = loop {
        tokio::select! {
            _ = retry.tick() => {
                attempts += 1;
                if attempts > 3 {
                    bail!("FCP handshake failed: no SYN-ACK after 3 attempts");
                }
                capture
                    .wire
                    .send_packet(&syn, address)
                    .context("FCP handshake send failed")?;
            }
            segment = capture.segments.recv() => {
                let segment = segment.context("FCP handshake aborted: capture stopped")?;
                if !same_endpoint(segment.src, address) || !same_endpoint(segment.dst, local) {
                    trace!(src = %segment.src, dst = %segment.dst, "FCP handshake dropped foreign segment");
                } else if segment.flags & RST != 0 {
                    bail!("FCP handshake refused by peer");
                } else if segment.flags & (SYN | ACK) == (SYN | ACK)
                    && segment.ack_num == isn.wrapping_add(1)
                {
                    break Session {
                        snd_isn: isn,
                        snd_nxt: isn.wrapping_add(1),
                        rcv_nxt: segment.seq.wrapping_add(1),
                        unacked: 0,
                        last_rx: Instant::now(),
                    };
                }
            }
        }
    };
    let (seq, ack_num) = session.controls();
    let ack = fake_tcp::build_packet(local, address, seq, ack_num, ACK, &[])
        .context("failed to build FCP handshake ACK")?;
    capture
        .wire
        .send_packet(&ack, address)
        .context("FCP handshake send failed")?;

    let flow = Arc::new(Flow {
        wire: capture.wire.clone(),
        source: local,
        peer: address,
        session: Mutex::new(session),
    });
    let queue = Queue::default();
    let pump = tokio::spawn({
        let flow = flow.clone();
        let queue = queue.clone();
        async move {
            let mut keepalive = interval(Duration::from_secs(20));
            keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
            keepalive.reset();
            loop {
                tokio::select! {
                    _ = keepalive.tick() => flow.control(ACK),
                    segment = capture.segments.recv() => {
                        let Some(segment) = segment else { break };
                        if !same_endpoint(segment.src, address) || !same_endpoint(segment.dst, local) {
                            trace!(src = %segment.src, dst = %segment.dst, "FCP pump dropped foreign segment");
                        } else if segment.flags & (RST | FIN) != 0 {
                            debug!("FCP session reset by peer");
                            break;
                        } else if segment.flags & SYN == 0
                            && (segment.flags & PSH != 0 || !segment.payload.is_empty())
                        {
                            flow.relay(&queue, segment);
                        }
                    }
                }
            }
            queue.close();
        }
    });
    Ok(Pipe {
        queue,
        link: Link::Fcp(flow),
        pump: Some(pump),
    })
}

struct Listener {
    wire: Arc<Wire>,
    address: SocketAddr,
    max_connections: usize,
    accept_tx: mpsc::Sender<Pipe>,
    sessions: HashMap<(SocketAddr, SocketAddr), (Arc<Flow>, Queue)>,
    pending: HashMap<(SocketAddr, SocketAddr), (Session, Instant)>,
    local_ips: HashSet<IpAddr>,
}

impl Listener {
    fn dispatch(&mut self, segment: Segment) {
        let port = self.address.port();
        if segment.src.port() == port && self.local_ips.contains(&segment.src.ip()) {
            return;
        }
        if segment.dst.port() != port
            || (!self.address.ip().is_unspecified() && segment.dst.ip() != self.address.ip())
        {
            trace!(dst = %segment.dst, "FCP listener dropped foreign segment");
            return;
        }
        if self.local_ips.len() < 32 {
            self.local_ips.insert(segment.dst.ip());
        }
        let key = (segment.src, segment.dst);
        if let Entry::Occupied(entry) = self.sessions.entry(key) {
            let (flow, queue) = entry.get();
            if !queue.is_closed() {
                flow.session.lock().last_rx = Instant::now();
                if segment.flags & (RST | FIN) != 0 {
                    queue.close();
                    entry.remove();
                } else if segment.flags & SYN != 0 {
                    flow.control(SYN | ACK);
                } else if segment.flags & PSH != 0 || !segment.payload.is_empty() {
                    flow.relay(queue, segment);
                }
                return;
            }
            entry.remove();
        }
        if segment.flags & SYN != 0 {
            if let Some((session, _)) = self.pending.get(&key) {
                send_control(
                    &self.wire,
                    segment.dst,
                    segment.src,
                    session.handshake(),
                    SYN | ACK,
                );
            } else if self.accept_tx.capacity() == 0 || self.pending.len() >= self.max_connections {
                trace!("FCP listener at capacity");
                send_control(
                    &self.wire,
                    segment.dst,
                    segment.src,
                    (0, segment.seq.wrapping_add(1)),
                    RST | ACK,
                );
            } else {
                let session = Session::new(segment.seq);
                send_control(
                    &self.wire,
                    segment.dst,
                    segment.src,
                    session.handshake(),
                    SYN | ACK,
                );
                self.pending.insert(key, (session, Instant::now()));
            }
            return;
        }
        if segment.flags & (RST | FIN) != 0 {
            self.pending.remove(&key);
            return;
        }
        if segment.flags & ACK != 0
            && let Entry::Occupied(entry) = self.pending.entry(key)
        {
            if entry.get().0.snd_nxt == segment.ack_num {
                let (mut session, _) = entry.remove();
                session.observe(segment.seq, segment.payload.len());
                let queue = Queue::default();
                if !segment.payload.is_empty() {
                    queue.push(segment.payload);
                }
                let flow = Arc::new(Flow {
                    wire: self.wire.clone(),
                    source: segment.dst,
                    peer: segment.src,
                    session: Mutex::new(session),
                });
                let pipe = Pipe {
                    queue: queue.clone(),
                    link: Link::Fcp(flow.clone()),
                    pump: None,
                };
                if self.accept_tx.try_send(pipe).is_ok() {
                    self.sessions.insert(key, (flow, queue));
                } else {
                    trace!("FCP listener accept queue full");
                }
            } else {
                trace!(src = %segment.src, "FCP listener dropped ACK with stale acknowledgment");
            }
            return;
        }
        if let Some((seq, ack_num, flags)) = unknown_reset(&segment) {
            send_control(&self.wire, segment.dst, segment.src, (seq, ack_num), flags);
        }
    }

    fn reap(&mut self) {
        self.sessions.retain(|_, (flow, queue)| {
            if flow.session.lock().is_idle() {
                queue.close();
            }
            !queue.is_closed()
        });
        self.pending.retain(|&(peer, local), (session, created)| {
            let stale = created.elapsed() >= Duration::from_secs(10);
            if stale {
                send_control(&self.wire, local, peer, session.controls(), RST | ACK);
            }
            !stale
        });
    }
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn listen(
    address: SocketAddr,
    max_connections: usize,
) -> Result<mpsc::Receiver<Pipe>> {
    let mut capture = Capture::new(
        spawn_blocking(move || Wire::open(address, address))
            .await
            .context("fcp listener task panicked")??,
    )?;
    let (accept_tx, accept_rx) = mpsc::channel(max_connections);
    let mut listener = Listener {
        wire: capture.wire.clone(),
        address,
        max_connections,
        accept_tx,
        sessions: HashMap::new(),
        pending: HashMap::new(),
        local_ips: HashSet::new(),
    };
    tokio::spawn(async move {
        let mut reap = interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                () = listener.accept_tx.closed() => break,
                _ = reap.tick() => listener.reap(),
                segment = capture.segments.recv() => match segment {
                    Some(segment) => listener.dispatch(segment),
                    None => break,
                },
            }
        }
        for (_, queue) in listener.sessions.values() {
            queue.close();
        }
    });
    Ok(accept_rx)
}
