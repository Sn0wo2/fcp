use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::lookup_host, sync::Semaphore, task::JoinSet, time::timeout};
use tracing::{info, warn};

use crate::{
    config::{Config, Network, OutboundConfig},
    endpoint::{Endpoint, Protocol},
    pipe::Pipe,
    rawtcp, udp,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[allow(clippy::module_name_repetitions)]
pub enum RouterError {
    #[error("TCP streams cannot be routed to or from datagram transports")]
    MixedTransport,
    #[error("splice, mptcp and tfo require Linux")]
    LinuxOnly,
    #[error("max_connections must be between 1 and 65536")]
    ConnectionLimit,
    #[error("inbounds is empty")]
    NoInbounds,
    #[error("outbound tag is empty")]
    EmptyOutboundTag,
    #[error("outbound {0} has no endpoints")]
    NoEndpoints(String),
    #[error("connect timeout must be positive")]
    InvalidTimeout,
    #[error("duplicate outbound tag")]
    DuplicateOutbound,
    #[error("route.final references an unknown outbound")]
    UnknownFinal,
    #[error("route references unknown inbound {0}")]
    UnknownInbound(String),
    #[error("unknown outbound {0}")]
    UnknownOutbound(String),
    #[error("duplicate inbound route")]
    DuplicateRoute,
    #[error("inbound tag is empty")]
    EmptyInboundTag,
    #[error("duplicate inbound tag")]
    DuplicateInbound,
    #[error("inbound listen address must be numeric IP:port (IPv6 in brackets)")]
    InvalidListenAddress,
    #[error("{0} listener stopped")]
    ListenerStopped(Endpoint),
    #[error("outbound datagram session closed")]
    SessionClosed,
    #[error(transparent)]
    Transport(#[from] crate::TransportError),
    #[error(transparent)]
    Task(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("resolve {0}: {1}")]
    Resolve(String, #[source] std::io::Error),
    #[error("no address connected: {0}")]
    NoAddress(String),
    #[error("all outbound transports failed: {0}")]
    AllFailed(String),
}

pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<(), RouterError> {
    if !(1..=65536).contains(&config.max_connections) {
        return Err(RouterError::ConnectionLimit);
    }
    if config.inbounds.is_empty() {
        return Err(RouterError::NoInbounds);
    }
    let mut outbounds = HashMap::new();
    for outbound in config.outbounds {
        if outbound.tag.is_empty() {
            return Err(RouterError::EmptyOutboundTag);
        }
        if outbound.endpoints.is_empty() {
            return Err(RouterError::NoEndpoints(outbound.tag));
        }
        if outbound.connect_timeout_ms == 0 {
            return Err(RouterError::InvalidTimeout);
        }
        if outbounds
            .insert(outbound.tag.clone(), Arc::new(outbound))
            .is_some()
        {
            return Err(RouterError::DuplicateOutbound);
        }
    }
    let default = outbounds
        .get(&config.route.final_outbound)
        .ok_or(RouterError::UnknownFinal)?;
    let mut routes = HashMap::new();
    for rule in &config.route.rules {
        if !config
            .inbounds
            .iter()
            .any(|inbound| inbound.tag == rule.inbound)
        {
            return Err(RouterError::UnknownInbound(rule.inbound.clone()));
        }
        let outbound = outbounds
            .get(&rule.outbound)
            .ok_or_else(|| RouterError::UnknownOutbound(rule.outbound.clone()))?;
        if routes.insert(rule.inbound.as_str(), outbound).is_some() {
            return Err(RouterError::DuplicateRoute);
        }
    }
    enum Transport<Stream, Datagram> {
        Tcp(Stream),
        Datagram(Datagram),
    }
    let network = config.network;
    if !cfg!(target_os = "linux") && (network.splice || network.tfo || network.mptcp) {
        return Err(RouterError::LinuxOnly);
    }
    let mut workers = JoinSet::new();
    let mut listeners: Vec<(String, Endpoint, _, _)> = Vec::new();
    for inbound in config.inbounds {
        if inbound.tag.is_empty() {
            return Err(RouterError::EmptyInboundTag);
        }
        if listeners.iter().any(|(tag, ..)| *tag == inbound.tag) {
            return Err(RouterError::DuplicateInbound);
        }
        let address: SocketAddr = inbound
            .listen
            .address
            .parse()
            .map_err(|_| RouterError::InvalidListenAddress)?;
        let outbound = Arc::clone(routes.get(inbound.tag.as_str()).unwrap_or(&default));
        if outbound.endpoints.iter().any(|e| {
            matches!(e.protocol, Protocol::Tcp) != matches!(inbound.listen.protocol, Protocol::Tcp)
        }) {
            return Err(RouterError::MixedTransport);
        }
        let accepted = match inbound.listen.protocol {
            Protocol::Tcp => {
                let socket = crate::platform::tcp_socket(address, network, true)?;
                socket.bind(address)?;
                Transport::Tcp(socket.listen(1024)?)
            }
            Protocol::Fcp => Transport::Datagram(
                rawtcp::listen(address, config.max_connections, &mut workers).await?,
            ),
            Protocol::Udp => Transport::Datagram(
                udp::listen(address, config.max_connections, &mut workers, network).await?,
            ),
        };
        listeners.push((inbound.tag, inbound.listen, accepted, outbound));
    }
    let slots = Arc::new(Semaphore::new(config.max_connections));
    let mut tasks = JoinSet::new();
    let (cancel, _) = tokio::sync::watch::channel(());
    for (tag, endpoint, mut accepted, outbound) in listeners {
        info!(%tag, transport = %endpoint, "inbound listening");
        let slots = slots.clone();
        let mut stop = cancel.subscribe();
        tasks.spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop.changed() => {sessions.shutdown().await;return Ok(());}
                    Some(completed) = sessions.join_next() => {
                        if let Err(error) = completed {
                            warn!(%error, "forwarding task failed");
                        }
                    }
                    incoming = async {
                        match &mut accepted {
                            Transport::Tcp(listener) => listener.accept().await.map(|(s, _)| Some(Transport::Tcp(s))),
                            Transport::Datagram(rx) => Ok(rx.recv().await.map(Transport::Datagram)),
                        }
                    } => {
                        let incoming = match incoming {
                            Ok(v) => v,
                            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::Interrupted) => continue,
                            Err(e) => break Err(RouterError::Io(e)),
                        };
                        let Some(incoming) = incoming else {
                            break Err(RouterError::ListenerStopped(endpoint));
                        };
                        let Ok(permit) = slots.clone().try_acquire_owned() else {
                            warn!(%tag, "connection limit reached");
                            continue;
                        };
                        let (tag, outbound) = (tag.clone(), outbound.clone());
                        sessions.spawn(async move {
                            let _permit = permit;
                            let result = match incoming {
                                Transport::Datagram(pipe) => forward(&outbound, pipe, network).await,
                                Transport::Tcp(stream) => crate::tcp::relay(stream, &outbound, network).await,
                            };
                            if let Err(error) = result {
                                warn!(inbound = %tag, error = %format!("{error:#}"), "forwarding failed");
                            }
                        });
                    }
                }
            }
        });
    }
    let result = tokio::select! {
        () = shutdown => Ok(()),
        Some(stopped) = tasks.join_next() => stopped.map_err(RouterError::from).and_then(std::convert::identity),
    };
    drop(cancel);
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined {
            warn!(%error,"listener task failed");
        }
    }
    workers.shutdown().await;
    result
}

#[allow(clippy::single_call_fn)]
async fn forward(
    outbound: &OutboundConfig,
    mut incoming: Pipe,
    network: Network,
) -> Result<(), RouterError> {
    let connect_timeout = Duration::from_millis(outbound.connect_timeout_ms);
    let mut errors = Vec::new();
    let mut endpoints = outbound.endpoints.iter();
    let mut outgoing = loop {
        let Some(endpoint) = endpoints.next() else {
            return Err(RouterError::AllFailed(errors.join("; ")));
        };
        let attempt = async {
            let protocol = endpoint.protocol;
            let connect = move |address| async move {
                match protocol {
                    Protocol::Udp => Ok(udp::connect(address, network).await?),
                    Protocol::Fcp => Ok(rawtcp::connect(address).await?),
                    Protocol::Tcp => Err(RouterError::MixedTransport),
                }
            };
            if let Ok(address) = endpoint.address.parse::<SocketAddr>() {
                return connect(address).await;
            }
            let mut attempts = JoinSet::new();
            for address in lookup_host(&endpoint.address)
                .await
                .map_err(|error| RouterError::Resolve(endpoint.address.clone(), error))?
                .take(16)
            {
                attempts.spawn(connect(address));
            }
            let mut failures = Vec::new();
            while let Some(result) = attempts.join_next().await {
                match result {
                    Ok(Ok(pipe)) => return Ok(pipe),
                    Ok(Err(error)) => failures.push(format!("{error:#}")),
                    Err(error) => failures.push(error.to_string()),
                }
            }
            Err(RouterError::NoAddress(failures.join("; ")))
        };
        let reason = match timeout(connect_timeout, attempt).await {
            Ok(Ok(pipe)) => {
                info!(transport = %endpoint, "outbound transport ready");
                break pipe;
            }
            Ok(Err(error)) => format!("{error:#}"),
            Err(_) => format!("connect exceeded {connect_timeout:?}"),
        };
        warn!(transport = %endpoint, %reason, "transport failed; trying next");
        errors.push(format!("{endpoint}: {reason}"));
    };
    let mut reply = bytes::BytesMut::new();
    loop {
        let sent = tokio::select! {
            received = incoming.recv() => {
                let Some(data) = received else { return Ok(()); };
                outgoing.send(&data).await
            }
            received = async {
                if let Pipe::Connected(socket) = &outgoing {
                    reply.clear();
                    reply.reserve(crate::utils::RECV_BUFFER);
                    socket.recv_buf(&mut reply).await?;
                    Ok(None)
                } else {
                    outgoing.recv().await.map(Some).ok_or(RouterError::SessionClosed)
                }
            } => incoming.send(received?.as_deref().unwrap_or(&reply)).await,
        };
        if let Err(error) = sent {
            if error.kind() != std::io::ErrorKind::InvalidInput {
                return Err(error.into());
            }
            let dropped = crate::INVALID_DATAGRAMS
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .wrapping_add(1);
            if dropped.is_power_of_two() {
                warn!(%error,dropped,"invalid datagram dropped");
            }
        }
    }
}
