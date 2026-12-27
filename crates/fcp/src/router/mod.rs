use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::lookup_host, sync::Semaphore, task::JoinSet, time::timeout};
use tracing::{info, warn};

use crate::{
    config::{Config, Network, OutboundConfig},
    endpoint::{Endpoint, Protocol},
    pipe::{Client, Pipe},
    rawtcp, udp,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[allow(clippy::module_name_repetitions)]
pub enum RouterError {
    #[error("TCP streams cannot be routed to or from datagram transports")]
    MixedTransport,
    #[error("+retry is outbound only")]
    RetryInbound,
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
        if inbound.listen.retry {
            return Err(RouterError::RetryInbound);
        }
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
            Protocol::Fcp { repair } => Transport::Datagram(
                rawtcp::listen(
                    address,
                    config.max_connections,
                    &mut workers,
                    network,
                    repair,
                )
                .await?,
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
    let mut replay = None;
    let invalid = |error: &std::io::Error| {
        if error.kind() == std::io::ErrorKind::InvalidInput {
            return true;
        }
        #[cfg(windows)]
        if error.raw_os_error() == Some(10_040) {
            return true;
        }
        #[cfg(unix)]
        if error.raw_os_error() == Some(libc::EMSGSIZE) {
            return true;
        }
        false
    };
    while let Some(endpoint) = endpoints.next() {
        let attempt = async {
            let addresses = lookup_host(&endpoint.address)
                .await
                .map_err(|error| RouterError::Resolve(endpoint.address.clone(), error))?;
            let mut failures = Vec::new();
            for address in addresses.take(16) {
                let result = match endpoint.protocol {
                    Protocol::Udp => udp::connect(address, network).await,
                    Protocol::Fcp { repair } => rawtcp::connect(address, network, repair).await,
                    Protocol::Tcp => return Err(RouterError::MixedTransport),
                };
                match result {
                    Ok(pipe) => return Ok(pipe),
                    Err(error) => failures.push(format!("{address}: {error:#}")),
                }
            }
            Err(RouterError::NoAddress(failures.join("; ")))
        };
        let mut outgoing = match timeout(connect_timeout, attempt)
            .await
            .map_err(|_| format!("connect exceeded {connect_timeout:?}"))
            .and_then(|result| result.map_err(|error| format!("{error:#}")))
        {
            Ok(pipe) => pipe,
            Err(reason) => {
                warn!(transport = %endpoint, %reason, "transport failed");
                errors.push(format!("{endpoint}: {reason}"));
                continue;
            }
        };
        info!(transport = %endpoint, "outbound transport ready");
        let mut awaiting = endpoint.retry && endpoints.len() != 0;
        let mut initial = replay.take();
        let mut timer = std::pin::pin!(None::<tokio::time::Sleep>);
        let reason = loop {
            let error = tokio::select! {
                received = async {
                    if let Some(data) = initial.take() {
                        Some((data, None))
                    } else {
                        incoming.recv().await.map(|(data, permit)| (data, Some(permit)))
                    }
                } => {
                    let Some((data, _permit)) = received else { return Ok(()) };
                    match outgoing.send(&data).await {
                        Ok(()) => {
                            if endpoints.len() == 0
                                && let Client::Udp { socket, .. } = &outgoing
                            {
                                incoming.enable_direct(socket);
                            }
                            if awaiting && replay.is_none() {
                                replay = Some(data);
                                timer.set(Some(tokio::time::sleep(connect_timeout)));
                            }
                            continue;
                        }
                        Err(error) if invalid(&error) => error,
                        Err(error) => {
                            if replay.is_none() {
                                replay = Some(data);
                            }
                            break error.to_string();
                        }
                    }
                }
                received = outgoing.recv(), if initial.is_none() => {
                    let data = match received {
                        Ok(Some(data)) => data,
                        Ok(None) => break RouterError::SessionClosed.to_string(),
                        Err(error) => break error.to_string(),
                    };
                    if awaiting {
                        awaiting = false;
                        replay = None;
                        timer.set(None);
                    }
                    match incoming.send(data).await {
                        Ok(()) => continue,
                        Err(error) if invalid(&error) => error,
                        Err(error) => return Err(error.into()),
                    }
                }
                () = async {
                    if let Some(deadline) = timer.as_mut().as_pin_mut() {
                        deadline.await;
                    } else {
                        std::future::pending().await
                    }
                } => break format!("first reply exceeded {connect_timeout:?}"),
            };
            let dropped = crate::INVALID_DATAGRAMS
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .wrapping_add(1);
            if dropped.is_power_of_two() {
                warn!(%error, dropped, "invalid datagram dropped");
            }
        };
        warn!(transport = %endpoint, %reason, "outbound transport failed");
        errors.push(format!("{endpoint}: {reason}"));
    }
    Err(RouterError::AllFailed(errors.join("; ")))
}
