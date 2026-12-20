use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{interval, sleep},
};
use tracing::trace;

use crate::{
    pipe::{Link, Pipe, Queue},
    utils::{RECV_BUFFER, RETRY_DELAY, wildcard},
};

#[allow(clippy::single_call_fn)]
pub(crate) async fn listen(
    address: SocketAddr,
    max_connections: usize,
) -> Result<mpsc::Receiver<Pipe>> {
    let socket = Arc::new(
        UdpSocket::bind(address)
            .await
            .context("failed to bind udp inbound socket")?,
    );
    let (accept_tx, accept_rx) = mpsc::channel(max_connections);
    tokio::spawn(async move {
        let mut sessions = HashMap::<SocketAddr, (Queue, Instant)>::new();
        let mut buffer = vec![0; RECV_BUFFER];
        let mut reap = interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                () = accept_tx.closed() => break,
                _ = reap.tick() => sessions.retain(|_, (queue, last_rx)| {
                    if last_rx.elapsed() >= Duration::from_secs(300) {
                        queue.close();
                    }
                    !queue.is_closed()
                }),
                received = socket.recv_from(&mut buffer) => {
                    let (frame, peer) = match received {
                        Ok((size, peer)) => (buffer.get(..size).unwrap_or_default().to_vec(), peer),
                        Err(error) => {
                            trace!(%error, "udp inbound socket error");
                            sleep(RETRY_DELAY).await;
                            continue;
                        }
                    };
                    if let Some((queue, last_rx)) = sessions.get_mut(&peer)
                        && !queue.is_closed()
                    {
                        *last_rx = Instant::now();
                        queue.push(frame);
                        continue;
                    }
                    if sessions.len() >= max_connections {
                        sessions.retain(|_, (queue, _)| !queue.is_closed());
                        if sessions.len() >= max_connections {
                            trace!("udp inbound at capacity");
                            continue;
                        }
                    }
                    let queue = Queue::default();
                    queue.push(frame);
                    let pipe = Pipe {
                        queue: queue.clone(),
                        link: Link::Udp {
                            socket: socket.clone(),
                            peer,
                            connected: false,
                        },
                        pump: None,
                    };
                    if accept_tx.try_send(pipe).is_ok() {
                        sessions.insert(peer, (queue, Instant::now()));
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
pub(crate) async fn connect(address: SocketAddr) -> Result<Pipe> {
    let socket = Arc::new(
        UdpSocket::bind(wildcard(address))
            .await
            .context("failed to bind udp outbound socket")?,
    );
    socket.connect(address).await?;
    let queue = Queue::default();
    let pump = tokio::spawn({
        let socket = socket.clone();
        let queue = queue.clone();
        async move {
            let mut buffer = vec![0; RECV_BUFFER];
            loop {
                match socket.recv(&mut buffer).await {
                    Ok(size) => queue.push(buffer.get(..size).unwrap_or_default().to_vec()),
                    Err(error) => {
                        trace!(%error, "udp pipe recv error");
                        queue.close();
                        break;
                    }
                }
            }
        }
    });
    Ok(Pipe {
        queue,
        link: Link::Udp {
            socket,
            peer: address,
            connected: true,
        },
        pump: Some(pump),
    })
}
