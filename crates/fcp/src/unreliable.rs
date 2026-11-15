use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use parking_lot::Mutex;
use rand::random;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tracing::{debug, trace};

use crate::{
    max_fudp_datagram_for,
    transport::{BoxDatagram, DatagramPipe, DatagramRecv, DatagramSend, DatagramShutdown, DgRecv},
    utils::{
        SEND_RETRY_DELAY, SEND_RETRY_LIMIT, UDP_BUFFER, mtu_of, route_mtu, seal_send, wildcard,
    },
    wire::{
        FAKE_HEADER_LEN, FIN_FRAME, FRAME_DATA, FRAME_FIN, FRAME_HEADER_LEN, FRAME_HELLO,
        FRAME_HELLO_ACK, FRAME_RST, FakeShape, HELLO_ACK_FRAME, HELLO_FRAME, parse_frames,
    },
};

struct UnreliablePipe {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    shape: Arc<FakeShape>,
    recv: DgRecv,
    budget: usize,
    _stop: Option<mpsc::UnboundedSender<()>>,
}

impl DatagramPipe for UnreliablePipe {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_> {
        let socket = self.socket.clone();
        let peer = self.peer;
        let shape = self.shape.clone();
        let budget = self.budget;
        Box::pin(async move {
            if data.len() > budget {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("fudp datagram exceeds the {budget}-byte path budget"),
                ));
            }
            let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + data.len());
            frame.push(FRAME_DATA);
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(&data);
            let mut datagram = Vec::with_capacity(FAKE_HEADER_LEN + frame.len());
            let mut failures = 0;
            loop {
                datagram.clear();
                shape.seal(&frame, &mut datagram);
                match socket.try_send_to(&datagram, peer) {
                    Ok(_) => break,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        socket.writable().await?;
                    }
                    Err(error) => {
                        failures += 1;
                        if failures >= SEND_RETRY_LIMIT {
                            return Err(error);
                        }
                        trace!(%error, "unreliable send deferred");
                        sleep(SEND_RETRY_DELAY).await;
                    }
                }
            }
            Ok(())
        })
    }

    fn recv(&mut self) -> DatagramRecv<'_> {
        let recv = self.recv.clone();
        Box::pin(async move { Ok(recv.recv().await) })
    }

    fn shutdown(&mut self) -> DatagramShutdown<'_> {
        seal_send(&self.socket, self.peer, &self.shape, &FIN_FRAME);
        self.recv.fin();
        Box::pin(async { Ok(()) })
    }
}

impl Drop for UnreliablePipe {
    fn drop(&mut self) {
        self.recv.close();
    }
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

#[allow(clippy::single_call_fn, clippy::indexing_slicing)]
pub(crate) async fn connect(address: SocketAddr) -> Result<BoxDatagram> {
    let std_socket = std::net::UdpSocket::bind(wildcard(address))
        .context("failed to bind unreliable client socket")?;
    std_socket
        .connect(address)
        .context("failed to connect unreliable client socket")?;
    let local_port = std_socket
        .local_addr()
        .context("failed to query unreliable client socket")?
        .port();
    let budget = max_fudp_datagram_for(
        mtu_of(&std_socket).unwrap_or(crate::DEFAULT_PATH_MTU),
        address.is_ipv4(),
    );
    std_socket
        .set_nonblocking(true)
        .context("failed to configure the unreliable client socket")?;
    let socket = Arc::new(
        UdpSocket::from_std(std_socket)
            .context("failed to register the unreliable client socket")?,
    );
    let shape = Arc::new(FakeShape::new(
        random::<u32>().max(1),
        local_port,
        address.port(),
    ));
    let recv = DgRecv::new();
    let (handshake_tx, mut handshake_rx) = mpsc::channel(1);
    let (stop_tx, mut stop_rx) = mpsc::unbounded_channel();
    tokio::spawn({
        let socket = socket.clone();
        let shape = shape.clone();
        let recv = recv.clone();
        async move {
            let mut buffer = vec![0; UDP_BUFFER];
            let mut established = false;
            let mut failures = 0;
            let mut hello = interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = stop_rx.recv() => break,
                    _ = hello.tick(), if !established => {
                        seal_send(&socket, address, &shape, &HELLO_FRAME);
                    }
                    received = socket.recv_from(&mut buffer) => match received {
                        Ok((size, from)) if from == address => {
                            failures = 0;
                            let payload = match FakeShape::unseal(&mut buffer[..size]) {
                                Some((payload, seq)) => {
                                    shape.observe(seq);
                                    payload
                                }
                                None => {
                                    trace!("unreliable client dropped datagram with bad header");
                                    continue;
                                }
                            };
                            let Some(frames) = parse_frames(payload) else {
                                trace!("unreliable client dropped malformed datagram");
                                continue;
                            };
                            for (tag, frame) in frames {
                                match tag {
                                    FRAME_DATA if established => {
                                        if frame.len() > budget {
                                            trace!(
                                                size = frame.len(),
                                                "unreliable client dropped oversized datagram"
                                            );
                                        } else {
                                            recv.push(frame.to_vec());
                                        }
                                    }
                                    FRAME_FIN if established => recv.fin(),
                                    FRAME_RST => recv.close(),
                                    FRAME_HELLO_ACK => {
                                        if !established {
                                            established = true;
                                            debug!("unreliable session established");
                                            if handshake_tx.send(()).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                    _ => trace!(tag, "unreliable client dropped unexpected frame"),
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(error) => {
                            failures += 1;
                            if failures >= SEND_RETRY_LIMIT {
                                debug!(%error, "unreliable client socket failed");
                                break;
                            }
                            sleep(SEND_RETRY_DELAY).await;
                        }
                    },
                }
            }
            recv.close();
        }
    });
    seal_send(&socket, address, &shape, &HELLO_FRAME);
    let established = timeout(HANDSHAKE_TIMEOUT, handshake_rx.recv()).await;
    match established {
        Ok(Some(())) => {}
        Ok(None) => bail!("unreliable handshake aborted"),
        Err(_) => {
            drop(stop_tx);
            bail!("unreliable handshake timed out after {HANDSHAKE_TIMEOUT:?}");
        }
    }
    tokio::spawn({
        let socket = socket.clone();
        let shape = shape.clone();
        let recv = recv.clone();
        async move {
            let mut ticker = interval(Duration::from_secs(20));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            while !recv.is_closed() {
                ticker.tick().await;
                if recv.is_closed() {
                    break;
                }
                seal_send(&socket, address, &shape, &HELLO_FRAME);
            }
        }
    });
    Ok(Box::new(UnreliablePipe {
        socket,
        peer: address,
        shape,
        recv,
        budget,
        _stop: Some(stop_tx),
    }))
}

#[derive(Debug)]
struct SessionEntry {
    recv: DgRecv,
    shape: Arc<FakeShape>,
    budget: usize,
    last_rx: Instant,
}

#[derive(Debug)]
pub(crate) struct Listener {
    accept_rx: mpsc::Receiver<BoxDatagram>,
    sessions: Arc<Mutex<HashMap<SocketAddr, SessionEntry>>>,
    _dispatcher: JoinHandle<()>,
}

impl Listener {
    #[allow(clippy::single_call_fn, clippy::indexing_slicing)]
    pub(crate) async fn bind(address: SocketAddr, max_connections: usize) -> Result<Self> {
        let socket = Arc::new(
            UdpSocket::bind(address)
                .await
                .context("failed to bind unreliable listener socket")?,
        );
        let local_port = socket
            .local_addr()
            .context("failed to query unreliable listener socket")?
            .port();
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
                                if size < FRAME_HEADER_LEN {
                                    trace!(size, "unreliable listener dropped short datagram");
                                    continue;
                                }
                                let payload = match FakeShape::unseal(&mut buffer[..size]) {
                                    Some((payload, seq)) => {
                                        if let Some(entry) = sessions.lock().get(&peer) {
                                            entry.shape.observe(seq);
                                        }
                                        payload
                                    }
                                    None => {
                                        trace!("unreliable listener dropped datagram with bad header");
                                        continue;
                                    }
                                };
                                let Some(frames) = parse_frames(payload) else {
                                    trace!("unreliable listener dropped malformed datagram");
                                    continue;
                                };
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
                                        (entry.recv.clone(), entry.shape.clone(), entry.budget)
                                    })
                                };
                                if let Some((recv, shape, budget)) = known {
                                    for (tag, frame) in frames {
                                        match tag {
                                            FRAME_DATA => {
                                                if frame.len() > budget {
                                                    trace!(
                                                        size = frame.len(),
                                                        "unreliable listener dropped oversized datagram"
                                                    );
                                                } else {
                                                    recv.push(frame.to_vec());
                                                }
                                            }
                                            FRAME_FIN => recv.fin(),
                                            FRAME_RST => recv.close(),
                                            FRAME_HELLO => {
                                                seal_send(&socket, peer, &shape, &HELLO_ACK_FRAME);
                                            }
                                            _ => trace!(tag, "unreliable listener dropped unexpected frame"),
                                        }
                                    }
                                    continue;
                                }
                                if frames.iter().any(|(tag, _)| *tag != FRAME_HELLO) {
                                    trace!("unreliable listener dropped pre-handshake datagram");
                                    continue;
                                }
                                if sessions.lock().len() >= max_connections {
                                    trace!("unreliable listener at capacity");
                                    continue;
                                }
                                let budget = max_fudp_datagram_for(route_mtu(peer), peer.is_ipv4());
                                let shape = Arc::new(FakeShape::new(
                                    random::<u32>().max(1),
                                    local_port,
                                    peer.port(),
                                ));
                                let recv = DgRecv::new();
                                let pipe = UnreliablePipe {
                                    socket: socket.clone(),
                                    peer,
                                    shape: shape.clone(),
                                    recv: recv.clone(),
                                    budget,
                                    _stop: None,
                                };
                                if accept_tx.try_send(Box::new(pipe)).is_err() {
                                    trace!("unreliable listener accept queue full");
                                    continue;
                                }
                                sessions.lock().insert(
                                    peer,
                                    SessionEntry {
                                        recv,
                                        shape: shape.clone(),
                                        budget,
                                        last_rx: Instant::now(),
                                    },
                                );
                                seal_send(&socket, peer, &shape, &HELLO_ACK_FRAME);
                            }
                            Err(error) => {
                                trace!(%error, "unreliable listener socket error");
                                sleep(SEND_RETRY_DELAY).await;
                            }
                        },
                    }
                }
            }
        });
        Ok(Self {
            accept_rx,
            sessions,
            _dispatcher: dispatcher,
        })
    }

    pub(crate) async fn accept(&mut self) -> Result<BoxDatagram> {
        self.accept_rx
            .recv()
            .await
            .context("unreliable listener stopped")
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        for entry in self.sessions.lock().values_mut() {
            entry.recv.close();
        }
        self._dispatcher.abort();
    }
}
