pub(crate) mod fake_tcp;

use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    ops::Range,
    sync::Arc,
    time::{Duration, Instant},
};

use rand::random;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{sync::mpsc, task::spawn_blocking, time::interval};

use crate::{
    QueueOverflow, TransportError,
    config::Network,
    pipe::{Client, Datagram, Peer, Pipe, Sessions},
    platform::{Capture, Wire},
    utils::wildcard,
};
use fake_tcp::{ACK, PSH, SYN, Segment, Session, same_endpoint};

const HISTORY: usize = 256;
pub(crate) const RECEIVE_WINDOW: u64 = 16 * 1024 * 1024;
const DUPLICATE_ACKS: u8 = 3;
const REPAIR_LIFETIME: Duration = Duration::from_millis(250);

struct Sent {
    seq: u32,
    data: Box<[u8]>,
    reports: u8,
    at: Instant,
}

#[derive(Default)]
pub(crate) struct Recovery {
    sent: VecDeque<Sent>,
    bytes: usize,
    pending: Option<Sent>,
    received: VecDeque<Range<u64>>,
    floor: u64,
    next: u64,
    reported: u64,
}

pub(crate) struct Flow {
    pub(crate) recovery: Option<Box<Recovery>>,
    wire: Arc<Wire>,
    source: SocketAddr,
    peer: SocketAddr,
    pub(crate) session: Session,
}

impl Flow {
    pub(crate) async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let session = &mut self.session;
        let gap = self.recovery.as_ref().is_some_and(|state| {
            state
                .received
                .back()
                .is_some_and(|last| state.next < last.end)
        });
        let ack = session.ack.filter(|_| {
            gap || self
                .recovery
                .as_ref()
                .is_none_or(|state| state.next != state.reported)
        });
        let flags = PSH | if session.first { SYN } else { 0 } | if ack.is_some() { ACK } else { 0 };
        let header = fake_tcp::build_headers(
            self.source,
            self.peer,
            session.seq,
            ack.unwrap_or_default(),
            flags,
            data,
        )?;
        self.wire
            .send_packet(&header, data, self.source, self.peer)
            .await?;
        if let Some(state) = &mut self.recovery {
            if ack.is_some() {
                state.reported = state.next;
            }
            let now = Instant::now();
            while let Some(frame) = state.sent.front()
                && (state.sent.len() >= HISTORY
                    || state.bytes + data.len() > 256 * 1024
                    || now.duration_since(frame.at) > REPAIR_LIFETIME)
            {
                state.bytes -= frame.data.len();
                state.sent.pop_front();
            }
            if !data.is_empty() && !session.first {
                state.bytes += data.len();
                state.sent.push_back(Sent {
                    seq: session.seq,
                    data: data.into(),
                    reports: 0,
                    at: now,
                });
            }
        }
        session.seq = session
            .seq
            .wrapping_add(data.len() as u32 + u32::from(session.first));
        session.first = false;
        Ok(())
    }

    pub(crate) fn accept(&mut self, segment: Segment) -> Option<bytes::Bytes> {
        let Some(state) = &mut self.recovery else {
            self.session.observe(&segment);
            return Some(segment.payload);
        };
        if !segment.payload.is_empty() || segment.flags & SYN != 0 {
            let base = state
                .received
                .back()
                .map_or((1_u64 << 32) + u64::from(segment.seq), |last| last.end);
            let offset = segment.seq.wrapping_sub(base as u32) as i32;
            let start = base.wrapping_add_signed(i64::from(offset));
            let end = start + segment.payload.len() as u64 + u64::from(segment.flags & SYN != 0);
            if start < state.floor || start.abs_diff(base) > RECEIVE_WINDOW {
                return None;
            }
            let index = state.received.partition_point(|r| r.end <= start);
            if state.received.get(index).is_some_and(|r| r.start < end) {
                return None;
            }
            let mut range = start..end;
            if state.received.get(index).is_some_and(|r| r.start == end)
                && let Some(right) = state.received.remove(index)
            {
                range.end = right.end;
            }
            if let Some(left) = index.checked_sub(1).and_then(|i| state.received.get_mut(i))
                && left.end == start
            {
                left.end = range.end;
            } else {
                state.received.insert(index, range);
            }
            state.floor = state.floor.max(end.saturating_sub(RECEIVE_WINDOW));
            while state.received.len() > HISTORY
                || state.received.front().is_some_and(|r| r.end < state.floor)
            {
                if let Some(old) = state.received.pop_front() {
                    state.floor = state.floor.max(old.end);
                }
            }
            let cursor = state.received.partition_point(|r| r.end <= state.next);
            if let Some(current) = state.received.get(cursor)
                && (state.next == 0 || current.start <= state.next)
                && state.next != current.end
            {
                state.next = current.end;
                self.session.ack = Some(current.end as u32);
            }
        }
        if segment.flags & ACK != 0
            && let Ok(index) = state
                .sent
                .binary_search_by(|frame| (frame.seq.wrapping_sub(segment.ack) as i32).cmp(&0))
            && let Some(frame) = state.sent.get_mut(index)
        {
            frame.reports += 1;
            if frame.reports > DUPLICATE_ACKS
                && let Some(frame) = state.sent.remove(index)
            {
                state.bytes -= frame.data.len();
                state.pending = Some(frame);
            }
        }
        Some(segment.payload)
    }

    pub(crate) async fn retransmit(&mut self) {
        let Some(state) = &mut self.recovery else {
            return;
        };
        let Some(frame) = &state.pending else { return };
        if frame.at.elapsed() <= REPAIR_LIFETIME
            && let Ok(header) =
                fake_tcp::build_headers(self.source, self.peer, frame.seq, 0, PSH, &frame.data)
            && let Err(error) = self
                .wire
                .send_packet(&header, &frame.data, self.source, self.peer)
                .await
        {
            tracing::debug!(%error, "FCP retransmission failed");
        }
        state.pending = None;
    }

    pub(crate) async fn recv(&mut self, capture: &mut Capture) -> Option<bytes::Bytes> {
        loop {
            self.retransmit().await;
            let segment = capture.recv().await?;
            if same_endpoint(segment.src, self.peer)
                && same_endpoint(segment.dst, self.source)
                && let Some(data) = self.accept(segment)
            {
                return Some(data);
            }
        }
    }
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn connect(
    address: SocketAddr,
    network: Network,
    repair: bool,
) -> Result<Client, TransportError> {
    let mut local = std::net::UdpSocket::bind(wildcard(address))
        .and_then(|probe| {
            probe.connect(address)?;
            probe.local_addr()
        })
        .map_err(|error| {
            TransportError::Setup(
                "failed to probe the FCP source endpoint".into(),
                Box::new(error),
            )
        })?;
    local.set_port(0);
    let port = Socket::new(
        Domain::for_address(local),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    port.bind(&local.into())?;
    let local = port
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
    let (wire, capture) = spawn_blocking(move || Wire::open(local, address, network)).await??;
    let flow = Flow {
        recovery: repair.then(Box::default),
        wire,
        source: local,
        peer: address,
        session: Session {
            seq: random(),
            ack: None,
            first: true,
        },
    };
    Ok(Client::Fcp {
        reply: bytes::Bytes::new(),
        flow,
        capture,
        _port: port,
    })
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn listen(
    address: SocketAddr,
    max_connections: usize,
    workers: &mut tokio::task::JoinSet<()>,
    network: Network,
    repair: bool,
) -> Result<mpsc::Receiver<Pipe>, TransportError> {
    let (wire, mut capture) =
        spawn_blocking(move || Wire::open(address, address, network)).await??;
    let (mut sessions, accept_rx) = Sessions::new(max_connections, QueueOverflow::FcpAccept);
    workers.spawn(async move {
        let mut reap = interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                () = sessions.accept.closed() => break,
                _ = reap.tick() => sessions.reap(),
                segment = capture.recv() => {
                    let Some(segment) = segment else { break };
                    let (peer, source) = (segment.src, segment.dst);
                    if source.port() != address.port()
                        || source.is_ipv4() != address.is_ipv4()
                        || (!address.ip().is_unspecified() && !same_endpoint(source, address))
                        || peer == source
                    {
                        continue;
                    }
                    sessions.dispatch((peer, source), Datagram::Fcp(segment), || Peer::Fcp(Flow {
                        recovery: repair.then(Box::default),
                        wire: wire.clone(),
                        source,
                        peer,
                        session: Session {
                            seq: random(),
                            ack: None,
                            first: false,
                        },
                    }));
                }
            }
        }
    });
    Ok(accept_rx)
}
