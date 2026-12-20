use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{interval, sleep},
};
use tracing::warn;

use crate::{
    TransportError,
    pipe::{Pipe, Queue},
    utils::{RECV_BUFFER, RETRY_DELAY, wildcard},
};

#[allow(clippy::single_call_fn)]
pub(crate) async fn listen(
    address: SocketAddr,
    max_connections: usize,
    workers: &mut tokio::task::JoinSet<()>,
    network: crate::config::Network,
) -> Result<mpsc::Receiver<Pipe>, TransportError> {
    let socket = Arc::new(UdpSocket::bind(address).await.map_err(|error| {
        TransportError::Setup("failed to bind udp inbound socket".into(), Box::new(error))
    })?);
    network.buffers(&socket2::SockRef::from(socket.as_ref()))?;
    let (accept_tx, accept_rx) = mpsc::channel(max_connections);
    workers.spawn(async move {
        let mut sessions = HashMap::<SocketAddr, (Queue, Instant)>::new();
        let mut buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
        let mut reap = interval(Duration::from_secs(10));
        loop {
            if !buffer.try_reclaim(RECV_BUFFER) {
                buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
            }
            tokio::select! {
                () = accept_tx.closed() => break,
                _ = reap.tick() => sessions.retain(|_, (queue, last_rx)| {
                    if last_rx.elapsed() >= Duration::from_secs(300) {
                        queue.close();
                        return false;
                    }
                    !queue.is_closed()
                }),
                received = socket.recv_buf_from(&mut buffer) => {
                    let (frame, peer) = match received {
                        Ok((size, peer)) => (buffer.split_to(size).freeze(), peer),
                        Err(error) => {
                            warn!(%error, "udp inbound socket error");
                            sleep(RETRY_DELAY).await;
                            continue;
                        }
                    };
                    let frame = if let Some((queue, last_rx)) = sessions.get_mut(&peer) {
                        match queue.push(frame) {
                            Ok(()) => {
                                *last_rx = Instant::now();
                                continue;
                            }
                            Err(frame) => frame,
                        }
                    } else { frame };
                    if sessions.len() >= max_connections {
                        sessions.retain(|_, (queue, _)| !queue.is_closed());
                        if sessions.len() >= max_connections {
                            crate::QueueOverflow::UdpAccept.record();
                            continue;
                        }
                    }
                    let queue = Queue::default();
                    drop(queue.push(frame));
                    let pipe=Pipe::Udp{queue:queue.clone(),socket:socket.clone(),peer};
                    match accept_tx.try_send(pipe) {
                        Ok(()) => { sessions.insert(peer, (queue, Instant::now())); }
                        Err(mpsc::error::TrySendError::Full(_)) => crate::QueueOverflow::UdpAccept.record(),
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
            }
        }
        for (queue, _) in sessions.values() {
            queue.close();
        }
    });
    Ok(accept_rx)
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn connect(
    address: SocketAddr,
    network: crate::config::Network,
) -> Result<Pipe, TransportError> {
    let socket = UdpSocket::bind(wildcard(address)).await?;
    network.buffers(&socket2::SockRef::from(&socket))?;
    socket.connect(address).await?;
    Ok(Pipe::Connected(socket))
}
