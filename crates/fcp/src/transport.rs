use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Poll, Waker},
};

use parking_lot::Mutex;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UdpSocket,
    task::JoinHandle,
};
use tracing::trace;

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub type DatagramSend<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
pub type DatagramRecv<'a> = Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>>;
pub type DatagramShutdown<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

pub trait DatagramPipe: Send + Unpin {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_>;
    fn recv(&mut self) -> DatagramRecv<'_>;
    fn shutdown(&mut self) -> DatagramShutdown<'_>;
}
pub type BoxDatagram = Box<dyn DatagramPipe>;

#[derive(Debug)]
struct DgRecvState {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
    fin_seen: bool,
    closed: bool,
    waker: Option<Waker>,
}

#[derive(Clone, Debug)]
pub(crate) struct DgRecv(Arc<Mutex<DgRecvState>>);

impl DgRecv {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(DgRecvState {
            queue: VecDeque::new(),
            bytes: 0,
            fin_seen: false,
            closed: false,
            waker: None,
        })))
    }

    fn wake(&self) {
        if let Some(waker) = self.0.lock().waker.take() {
            waker.wake();
        }
    }

    pub(crate) fn push(&self, data: Vec<u8>) {
        let mut recv = self.0.lock();
        if recv.closed
            || recv.fin_seen
            || recv.bytes + data.len() > 256 * 1024
            || recv.queue.len() >= 512
        {
            trace!("datagram queue full; dropping frame");
            return;
        }
        recv.bytes += data.len();
        recv.queue.push_back(data);
        drop(recv);
        self.wake();
    }

    pub(crate) fn fin(&self) {
        self.0.lock().fin_seen = true;
        self.wake();
    }

    pub(crate) fn close(&self) {
        let mut recv = self.0.lock();
        recv.closed = true;
        recv.fin_seen = true;
        drop(recv);
        self.wake();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0.lock().closed
    }

    pub(crate) async fn recv(&self) -> Option<Vec<u8>> {
        poll_fn(|cx| {
            let mut recv = self.0.lock();
            if let Some(data) = recv.queue.pop_front() {
                recv.bytes -= data.len();
                return Poll::Ready(Some(data));
            }
            if recv.closed || recv.fin_seen {
                return Poll::Ready(None);
            }
            recv.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

pub(crate) struct UdpPipe {
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) peer: SocketAddr,
    pub(crate) recv: DgRecv,
    pub(crate) pump: Mutex<Option<JoinHandle<()>>>,
}

impl DatagramPipe for UdpPipe {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_> {
        let socket = self.socket.clone();
        let peer = self.peer;
        Box::pin(async move {
            if data.len() > 65507 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "udp datagram exceeds 65507 bytes",
                ));
            }
            socket.send_to(&data, peer).await?;
            Ok(())
        })
    }

    fn recv(&mut self) -> DatagramRecv<'_> {
        let recv = self.recv.clone();
        Box::pin(async move { Ok(recv.recv().await) })
    }

    fn shutdown(&mut self) -> DatagramShutdown<'_> {
        self.recv.close();
        Box::pin(async { Ok(()) })
    }
}

impl Drop for UdpPipe {
    fn drop(&mut self) {
        self.recv.close();
        if let Some(pump) = self.pump.lock().take() {
            pump.abort();
        }
    }
}
