use std::{collections::VecDeque, io, net::SocketAddr, sync::Arc};

use parking_lot::Mutex;
use tokio::net::UdpSocket;

use crate::rawtcp::{Capture, Flow};

#[derive(Default)]
struct QueueState {
    frames: VecDeque<bytes::Bytes>,
    bytes: usize,
    closed: bool,
}

#[derive(Clone, Default)]
pub(crate) struct Queue(Arc<Inbox>);

#[derive(Default)]
struct Inbox {
    state: Mutex<QueueState>,
    ready: tokio::sync::Notify,
}

impl Queue {
    pub(crate) fn push(&self, frame: bytes::Bytes) -> Result<(), bytes::Bytes> {
        let len = frame.len();
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(frame);
        }
        if state.bytes + len > 256 * 1024 || state.frames.len() >= 512 {
            drop(state);
            crate::QueueOverflow::Datagram.record();
            return Ok(());
        }
        let wake = state.frames.is_empty();
        state.bytes += len;
        state.frames.push_back(frame);
        drop(state);
        if wake {
            self.0.ready.notify_one();
        }
        Ok(())
    }

    pub(crate) fn close(&self) {
        let mut state = self.0.state.lock();
        state.closed = true;
        drop(state);
        self.0.ready.notify_one();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0.state.lock().closed
    }
}

pub(crate) enum Pipe {
    Udp {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        queue: Queue,
    },
    Connected(UdpSocket),
    Fcp {
        flow: Arc<Flow>,
        queue: Queue,
    },
    Client(Flow, Capture),
}

impl Pipe {
    pub(crate) async fn send(&self, data: &[u8]) -> io::Result<()> {
        let n = match self {
            Self::Connected(socket) => socket.send(data).await?,
            Self::Udp { socket, peer, .. } => socket.send_to(data, *peer).await?,
            Self::Fcp { flow, .. } => return flow.send(data),
            Self::Client(flow, _) => return flow.send(data),
        };
        if n != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    pub(crate) async fn recv(&mut self) -> Option<bytes::Bytes> {
        let queue = match self {
            Self::Client(flow, capture) => return flow.recv(capture).await,
            Self::Udp { queue, .. } | Self::Fcp { queue, .. } => queue,
            Self::Connected(_) => return None,
        };
        loop {
            {
                let mut state = queue.0.state.lock();
                if let Some(frame) = state.frames.pop_front() {
                    state.bytes -= frame.len();
                    return Some(frame);
                }
                if state.closed {
                    return None;
                }
            }
            queue.0.ready.notified().await;
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if let Self::Udp { queue, .. } | Self::Fcp { queue, .. } = self {
            queue.close();
        }
    }
}
