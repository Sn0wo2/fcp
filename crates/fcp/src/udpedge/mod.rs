use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use parking_lot::Mutex;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{interval, sleep},
};
use tracing::trace;

use crate::{
    transport::{BoxDatagram, DgRecv, UdpPipe},
    utils::UDP_BUFFER,
};

#[derive(Debug)]
struct SessionEntry {
    recv: DgRecv,
    last_rx: Instant,
}

#[derive(Debug)]
pub(crate) struct InboundListener {
    accept_rx: mpsc::Receiver<BoxDatagram>,
    sessions: Arc<Mutex<HashMap<SocketAddr, SessionEntry>>>,
    dispatcher: JoinHandle<()>,
}

impl InboundListener {
    #[allow(clippy::single_call_fn, clippy::indexing_slicing)]
    pub(crate) async fn bind(address: SocketAddr, max_connections: usize) -> Result<Self> {
        let socket = Arc::new(
            UdpSocket::bind(address)
                .await
                .context("failed to bind udp inbound socket")?,
        );
        let (accept_tx, accept_rx) = mpsc::channel::<BoxDatagram>(max_connections);
        let sessions = Arc::new(Mutex::new(HashMap::<SocketAddr, SessionEntry>::new()));
        let dispatcher = tokio::spawn({
            let sessions = sessions.clone();
            async move {
                let mut buffer = vec![0; UDP_BUFFER];
                let mut reap = interval(Duration::from_secs(10));
                loop {
                    tokio::select! {
                        _ = reap.tick() => {
                            sessions.lock().retain(|_, entry| {
                                if entry.last_rx.elapsed() >= Duration::from_secs(300) {
                                    entry.recv.close();
                                    false
                                } else {
                                    !entry.recv.is_closed()
                                }
                            });
                        }
                        received = socket.recv_from(&mut buffer) => match received {
                            Ok((size, peer)) => {
                                let known = {
                                    let mut sessions = sessions.lock();
                                    if sessions
                                        .get(&peer)
                                        .is_some_and(|entry| entry.recv.is_closed())
                                    {
                                        sessions.remove(&peer);
                                    }
                                    sessions.get_mut(&peer).map(|entry| {
                                        entry.last_rx = Instant::now();
                                        entry.recv.clone()
                                    })
                                };
                                if let Some(recv) = known {
                                    recv.push(buffer[..size].to_vec());
                                    continue;
                                }
                                let recv = {
                                    let mut map = sessions.lock();
                                    if map.len() >= max_connections {
                                        map.retain(|_, entry| !entry.recv.is_closed());
                                        if map.len() >= max_connections {
                                            trace!("udp inbound at capacity");
                                            continue;
                                        }
                                    }
                                    let recv = DgRecv::new();
                                    map.insert(
                                        peer,
                                        SessionEntry {
                                            recv: recv.clone(),
                                            last_rx: Instant::now(),
                                        },
                                    );
                                    recv
                                };
                                recv.push(buffer[..size].to_vec());
                                let pipe = UdpPipe {
                                    socket: socket.clone(),
                                    peer,
                                    recv,
                                    pump: Mutex::new(None),
                                };
                                if accept_tx.try_send(Box::new(pipe)).is_err() {
                                    sessions.lock().remove(&peer);
                                }
                            }
                            Err(error) => {
                                trace!(%error, "udp inbound socket error");
                                sleep(Duration::from_millis(10)).await;
                            }
                        },
                    }
                }
            }
        });
        Ok(Self {
            accept_rx,
            sessions,
            dispatcher,
        })
    }

    pub(crate) async fn accept(&mut self) -> Result<BoxDatagram> {
        self.accept_rx.recv().await.context("udp inbound stopped")
    }
}

impl Drop for InboundListener {
    fn drop(&mut self) {
        for entry in self.sessions.lock().values_mut() {
            entry.recv.close();
        }
        self.dispatcher.abort();
    }
}
