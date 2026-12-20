pub(crate) mod fake_tcp;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::TransportError;
use parking_lot::Mutex;
use rand::random;
use tokio::{sync::mpsc, task::spawn_blocking, time::interval};
use tracing::trace;

use crate::{
    pipe::{Pipe, Queue},
    platform::Wire,
    utils::wildcard,
};
use fake_tcp::{ACK, PSH, SYN, Segment, Session, same_endpoint};

pub(crate) struct Flow {
    wire: Arc<Wire>,
    source: SocketAddr,
    peer: SocketAddr,
    session: Mutex<Session>,
}

impl Flow {
    pub(crate) fn send(&self, data: &[u8]) -> io::Result<()> {
        let mut session = self.session.lock();
        let flags =
            PSH | if session.first { SYN } else { 0 } | if session.ack.is_some() { ACK } else { 0 };
        let header = fake_tcp::build_headers(
            self.source,
            self.peer,
            session.seq,
            session.ack.unwrap_or_default(),
            flags,
            data,
        )?;
        session.seq = session
            .seq
            .wrapping_add(data.len() as u32 + u32::from(session.first));
        session.first = false;
        drop(session);
        self.wire.send_packet(&header, data, self.source, self.peer)
    }
    pub(crate) async fn recv(&mut self, capture: &mut Capture) -> Option<bytes::Bytes> {
        while let Some(segment) = capture.recv().await {
            if same_endpoint(segment.src, self.peer) && same_endpoint(segment.dst, self.source) {
                self.session.get_mut().observe(&segment);
                return Some(segment.payload);
            }
        }
        None
    }

    fn relay(&self, queue: &Queue, segment: Segment) {
        self.session.lock().observe(&segment);
        if queue.push(segment.payload).is_err() {
            tracing::warn!("FCP packet dropped on closed queue");
        }
    }
}
pub(crate) struct Capture {
    wire: Arc<Wire>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    buffer: bytes::BytesMut,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    segments: mpsc::Receiver<Segment>,
}

impl Capture {
    async fn open(local: SocketAddr, remote: SocketAddr) -> Result<Self, TransportError> {
        let wire = Arc::new(spawn_blocking(move || Wire::open(local, remote)).await??);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Ok(Self {
                wire,
                buffer: bytes::BytesMut::with_capacity(crate::utils::RECV_BUFFER * 2),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let (segments_tx, segments) = mpsc::channel(256);
            std::thread::Builder::new()
                .name("fcp-capture".to_owned())
                .spawn({
                    let wire = wire.clone();
                    move || wire.capture(|segment| segments_tx.blocking_send(segment).is_ok())
                })
                .map_err(|error| {
                    TransportError::Setup(
                        "failed to spawn the FCP capture thread".into(),
                        Box::new(error),
                    )
                })?;
            Ok(Self { wire, segments })
        }
    }

    async fn recv(&mut self) -> Option<Segment> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.wire.recv(&mut self.buffer).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            self.segments.recv().await
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.wire.stop();
    }
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn connect(address: SocketAddr) -> Result<Pipe, TransportError> {
    let local = std::net::UdpSocket::bind(wildcard(address))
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
    let capture = Capture::open(local, address).await?;
    let flow = Flow {
        wire: capture.wire.clone(),
        source: local,
        peer: address,
        session: Mutex::new(Session {
            seq: random(),
            ack: None,
            first: true,
        }),
    };
    Ok(Pipe::Client(flow, capture))
}

struct Listener {
    wire: Arc<Wire>,
    address: SocketAddr,
    max_connections: usize,
    accept_tx: mpsc::Sender<Pipe>,
    sessions: HashMap<(SocketAddr, SocketAddr), (Arc<Flow>, Queue, Instant)>,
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
        if let Some((flow, queue, last_rx)) = self.sessions.get_mut(&key) {
            if !queue.is_closed() {
                *last_rx = Instant::now();
                flow.relay(queue, segment);
                return;
            }
            self.sessions.remove(&key);
        }
        if self.sessions.len() >= self.max_connections {
            crate::QueueOverflow::FcpAccept.record();
            return;
        }
        let permit = match self.accept_tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                crate::QueueOverflow::FcpAccept.record();
                return;
            }
            Err(mpsc::error::TrySendError::Closed(())) => return,
        };
        let queue = Queue::default();
        let flow = Arc::new(Flow {
            wire: self.wire.clone(),
            source: segment.dst,
            peer: segment.src,
            session: Mutex::new(Session {
                seq: random(),
                ack: None,
                first: false,
            }),
        });
        flow.relay(&queue, segment);
        permit.send(Pipe::Fcp {
            queue: queue.clone(),
            flow: flow.clone(),
        });
        self.sessions.insert(key, (flow, queue, Instant::now()));
    }
    fn reap(&mut self) {
        self.sessions.retain(|_, (_, queue, last_rx)| {
            if last_rx.elapsed() >= Duration::from_secs(300) {
                queue.close();
            }
            !queue.is_closed()
        });
    }
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn listen(
    address: SocketAddr,
    max_connections: usize,
    workers: &mut tokio::task::JoinSet<()>,
) -> Result<mpsc::Receiver<Pipe>, TransportError> {
    let mut capture = Capture::open(address, address).await?;
    let (accept_tx, accept_rx) = mpsc::channel(max_connections);
    let mut listener = Listener {
        wire: capture.wire.clone(),
        address,
        max_connections,
        accept_tx,
        sessions: HashMap::new(),
        local_ips: HashSet::new(),
    };
    workers.spawn(async move {
        let mut reap = interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                () = listener.accept_tx.closed() => break,
                _ = reap.tick() => listener.reap(),
                segment = capture.recv() => match segment {
                    Some(segment) => listener.dispatch(segment),
                    None => break,
                },
            }
        }
        for (_, queue, _) in listener.sessions.values() {
            queue.close();
        }
    });
    Ok(accept_rx)
}
