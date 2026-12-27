use std::{
    collections::HashMap,
    hash::Hash,
    io,
    net::SocketAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};

use crate::{
    QueueOverflow,
    platform::Capture,
    rawtcp::{
        Flow, RECEIVE_WINDOW,
        fake_tcp::{SYN, Segment},
    },
};

const QUEUE_BYTES: usize = 256 * 1024;

struct Forwarding {
    direct: OnceLock<Weak<UdpSocket>>,
    ack: AtomicU32,
}

struct Inbox {
    forwarding: Arc<Forwarding>,
    frames: mpsc::Sender<(Datagram, OwnedSemaphorePermit)>,
    bytes: Arc<Semaphore>,
    syn: Option<u32>,
    last_rx: Instant,
}

pub(crate) struct Sessions<K> {
    peers: HashMap<K, Inbox>,
    pub(crate) accept: mpsc::Sender<Pipe>,
    closed: Arc<AtomicBool>,
    overflow: QueueOverflow,
}

pub(crate) enum Datagram {
    Udp(Bytes),
    Fcp(Segment),
}

impl<K: Hash + Eq> Sessions<K> {
    pub(crate) fn new(limit: usize, overflow: QueueOverflow) -> (Self, mpsc::Receiver<Pipe>) {
        let (accept, rx) = mpsc::channel(limit);
        (
            Self {
                peers: HashMap::new(),
                accept,
                closed: Arc::default(),
                overflow,
            },
            rx,
        )
    }

    pub(crate) fn dispatch(&mut self, key: K, frame: Datagram, open: impl FnOnce() -> Peer) {
        let now = Instant::now();
        let mut accepted = None;
        let syn = match &frame {
            Datagram::Fcp(segment) if segment.flags & SYN != 0 => Some(segment.seq),
            _ => None,
        };
        if let Some(seq) = syn
            && let Some(inbox) = self.peers.get_mut(&key)
            && inbox.syn.replace(seq).map_or_else(
                || {
                    let ack = inbox.forwarding.ack.load(Ordering::Relaxed);
                    u64::from((seq.wrapping_sub(ack) as i32).unsigned_abs()) > RECEIVE_WINDOW
                },
                |initial| initial != seq,
            )
        {
            self.peers.remove(&key);
        }
        let inbox = if let Some(inbox) = self.peers.get_mut(&key)
            && !inbox.frames.is_closed()
        {
            inbox
        } else {
            if self.peers.len() >= self.accept.max_capacity() && self.closed.load(Ordering::Acquire)
            {
                self.reap();
            }
            if self.peers.len() >= self.accept.max_capacity() {
                self.overflow.record();
                return;
            }
            let slot = match self.accept.try_reserve() {
                Ok(slot) => slot,
                Err(mpsc::error::TrySendError::Full(())) => {
                    self.overflow.record();
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(())) => return,
            };
            let (frames, queue) = mpsc::channel(512);
            let forwarding = Arc::new(Forwarding {
                direct: OnceLock::new(),
                ack: AtomicU32::new(match &frame {
                    Datagram::Fcp(segment) => segment.seq,
                    Datagram::Udp(_) => 0,
                }),
            });
            accepted = Some((
                slot,
                Pipe {
                    peer: open(),
                    forwarding: forwarding.clone(),
                    closed: self.closed.clone(),
                    queue,
                },
            ));
            self.peers
                .entry(key)
                .insert_entry(Inbox {
                    frames,
                    bytes: Arc::new(Semaphore::new(QUEUE_BYTES)),
                    forwarding,
                    syn,
                    last_rx: now,
                })
                .into_mut()
        };
        let state = &inbox.forwarding;
        let data = match &frame {
            Datagram::Udp(data) => data,
            Datagram::Fcp(segment) => {
                let current = state.ack.load(Ordering::Relaxed);
                state
                    .ack
                    .store(segment.next_ack(current), Ordering::Relaxed);
                &segment.payload
            }
        };
        inbox.last_rx = now;
        if let Some(socket) = state.direct.get()
            && inbox.bytes.available_permits() == QUEUE_BYTES
            && let Some(socket) = socket.upgrade()
            && socket.try_send(data).is_ok()
        {
            return;
        }
        let weight = data.len().max(1) as u32;
        let Ok(permit) = inbox.bytes.clone().try_acquire_many_owned(weight) else {
            QueueOverflow::Datagram.record();
            return;
        };
        match inbox.frames.try_send((frame, permit)) {
            Ok(()) => {
                if let Some((slot, pipe)) = accepted {
                    slot.send(pipe);
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => QueueOverflow::Datagram.record(),
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    pub(crate) fn reap(&mut self) {
        self.closed.store(false, Ordering::Relaxed);
        let now = Instant::now();
        self.peers.retain(|_, inbox| {
            !inbox.frames.is_closed()
                && now.duration_since(inbox.last_rx) < Duration::from_secs(300)
        });
    }
}

pub(crate) enum Peer {
    Udp(Arc<UdpSocket>, SocketAddr),
    Fcp(Flow),
}

pub(crate) struct Pipe {
    peer: Peer,
    closed: Arc<AtomicBool>,
    forwarding: Arc<Forwarding>,
    queue: mpsc::Receiver<(Datagram, OwnedSemaphorePermit)>,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.queue.close();
        self.closed.store(true, Ordering::Release);
    }
}

impl Pipe {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn enable_direct(&self, socket: &Arc<UdpSocket>) {
        if !matches!(&self.peer, Peer::Fcp(flow) if flow.recovery.is_some()) {
            self.forwarding
                .direct
                .get_or_init(|| Arc::downgrade(socket));
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<(Bytes, OwnedSemaphorePermit)> {
        loop {
            if let Peer::Fcp(flow) = &mut self.peer {
                flow.retransmit().await;
            }
            let (frame, permit) = self.queue.recv().await?;
            match frame {
                Datagram::Udp(data) => return Some((data, permit)),
                Datagram::Fcp(segment) => {
                    if let Peer::Fcp(flow) = &mut self.peer
                        && let Some(data) = flow.accept(segment)
                    {
                        return Some((data, permit));
                    }
                }
            }
        }
    }

    pub(crate) async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.peer {
            Peer::Udp(socket, peer) => {
                if socket.send_to(data, *peer).await? != data.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(())
            }
            Peer::Fcp(flow) => {
                if flow.recovery.is_none() {
                    flow.session.ack = Some(self.forwarding.ack.load(Ordering::Relaxed));
                }
                flow.send(data).await
            }
        }
    }
}

pub(crate) enum Client {
    Udp {
        socket: Arc<UdpSocket>,
        reply: bytes::BytesMut,
    },
    Fcp {
        flow: Flow,
        capture: Capture,
        _port: socket2::Socket,
        reply: Bytes,
    },
}

impl Client {
    pub(crate) async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp { socket, .. } => {
                if socket.send(data).await? != data.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(())
            }
            Self::Fcp { flow, .. } => flow.send(data).await,
        }
    }

    pub(crate) async fn recv(&mut self) -> io::Result<Option<&[u8]>> {
        match self {
            Self::Udp { socket, reply } => {
                reply.clear();
                reply.reserve(crate::utils::RECV_BUFFER);
                socket.recv_buf(reply).await?;
                Ok(Some(reply))
            }
            Self::Fcp {
                flow,
                capture,
                reply,
                ..
            } => {
                *reply = Bytes::new();
                let Some(data) = flow.recv(capture).await else {
                    return Ok(None);
                };
                *reply = data;
                Ok(Some(reply))
            }
        }
    }
}
