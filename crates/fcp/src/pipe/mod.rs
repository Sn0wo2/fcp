use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Poll, Waker},
};

use parking_lot::{Mutex, MutexGuard};
use tokio::{net::UdpSocket, task::JoinHandle};
use tracing::{debug, trace};

use crate::rawtcp::{
    Flow,
    fake_tcp::{ACK, RST},
};

#[derive(Default)]
struct QueueState {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    closed: bool,
    waker: Option<Waker>,
}

#[derive(Clone, Default)]
pub(crate) struct Queue(Arc<Mutex<QueueState>>);

fn wake(mut state: MutexGuard<'_, QueueState>) {
    let waker = state.waker.take();
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
}

impl Queue {
    pub(crate) fn push(&self, frame: Vec<u8>) {
        let mut state = self.0.lock();
        if state.closed || state.bytes + frame.len() > 256 * 1024 || state.frames.len() >= 512 {
            trace!("datagram queue full; dropping frame");
            return;
        }
        state.bytes += frame.len();
        state.frames.push_back(frame);
        wake(state);
    }

    pub(crate) fn close(&self) {
        let mut state = self.0.lock();
        state.closed = true;
        wake(state);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0.lock().closed
    }
}

pub(crate) enum Link {
    Udp {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        connected: bool,
    },
    Fcp(Arc<Flow>),
}

pub(crate) struct Pipe {
    pub(crate) queue: Queue,
    pub(crate) link: Link,
    pub(crate) pump: Option<JoinHandle<()>>,
}

impl Pipe {
    pub(crate) async fn send(&self, data: &[u8]) -> io::Result<()> {
        let sent = match &self.link {
            Link::Udp {
                socket,
                peer,
                connected,
            } => {
                let max_payload = if peer.is_ipv4() { 65507 } else { 65527 };
                if data.len() > max_payload {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("udp datagram exceeds {max_payload} bytes"),
                    ))
                } else if *connected {
                    socket.send(data).await.map(drop)
                } else {
                    socket.send_to(data, *peer).await.map(drop)
                }
            }
            Link::Fcp(flow) => flow.send(data),
        };
        match sent {
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                debug!(%error, "dropping undeliverable datagram");
                Ok(())
            }
            sent => sent,
        }
    }

    pub(crate) async fn recv(&self) -> Option<Vec<u8>> {
        poll_fn(|cx| {
            let mut state = self.queue.0.lock();
            if let Some(frame) = state.frames.pop_front() {
                state.bytes -= frame.len();
                return Poll::Ready(Some(frame));
            }
            if state.closed {
                return Poll::Ready(None);
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if let Link::Fcp(flow) = &self.link {
            flow.control(RST | ACK);
        }
        self.queue.close();
        if let Some(pump) = &self.pump {
            pump.abort();
        }
    }
}
