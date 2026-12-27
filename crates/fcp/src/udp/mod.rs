use std::{io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{interval, sleep},
};
use tracing::warn;

use crate::{
    QueueOverflow, TransportError,
    config::Network,
    pipe::{Client, Datagram, Peer, Pipe, Sessions},
    utils::{RECV_BUFFER, RETRY_DELAY, wildcard},
};

#[allow(clippy::single_call_fn)]
pub(crate) async fn listen(
    address: SocketAddr,
    max_connections: usize,
    workers: &mut tokio::task::JoinSet<()>,
    network: Network,
) -> Result<mpsc::Receiver<Pipe>, TransportError> {
    let socket = Arc::new(UdpSocket::bind(address).await.map_err(|error| {
        TransportError::Setup("failed to bind udp inbound socket".into(), Box::new(error))
    })?);
    network.buffers(&socket2::SockRef::from(socket.as_ref()))?;
    let (mut sessions, accept_rx) = Sessions::new(max_connections, QueueOverflow::UdpAccept);
    workers.spawn(async move {
        let mut buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
        let mut reap = interval(Duration::from_secs(10));
        loop {
            if !buffer.try_reclaim(RECV_BUFFER) {
                buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
            }
            tokio::select! {
                () = sessions.accept.closed() => break,
                _ = reap.tick() => sessions.reap(),
                received = socket.recv_buf_from(&mut buffer) => {
                    match received {
                        Ok((size, peer)) => {
                            let data = buffer.split_to(size).freeze();
                            sessions.dispatch(peer, Datagram::Udp(data), || Peer::Udp(socket.clone(), peer));
                        }
                        Err(error) if matches!(error.kind(),
                            ErrorKind::Interrupted | ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
                        ) => {}
                        Err(error) => {
                            warn!(%error, "udp inbound socket error");
                            sleep(RETRY_DELAY).await;
                        }
                    }
                }
            }
        }
    });
    Ok(accept_rx)
}

#[allow(clippy::single_call_fn)]
pub(crate) async fn connect(
    address: SocketAddr,
    network: Network,
) -> Result<Client, TransportError> {
    let socket = UdpSocket::bind(wildcard(address)).await?;
    network.buffers(&socket2::SockRef::from(&socket))?;
    socket.connect(address).await?;
    Ok(Client::Udp {
        socket: Arc::new(socket),
        reply: bytes::BytesMut::new(),
    })
}
