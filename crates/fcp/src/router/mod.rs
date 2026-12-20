use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use tokio::{
    net::lookup_host,
    sync::Semaphore,
    task::JoinSet,
    time::{sleep, timeout},
};
use tracing::{info, warn};

use crate::{
    config::{Config, OutboundConfig},
    endpoint::{Endpoint, Protocol},
    pipe::Pipe,
    rawtcp, udp,
};

pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<()> {
    ensure!(
        (1..=65536).contains(&config.max_connections),
        "max_connections must be between 1 and 65536"
    );
    ensure!(!config.inbounds.is_empty(), "inbounds is empty");
    let mut outbounds = HashMap::new();
    for outbound in config.outbounds {
        ensure!(!outbound.tag.is_empty(), "outbound tag is empty");
        ensure!(
            !outbound.endpoints.is_empty(),
            "outbound {} has no endpoints",
            outbound.tag
        );
        ensure!(
            outbound.connect_timeout_ms > 0,
            "connect timeout must be positive"
        );
        ensure!(
            outbounds
                .insert(outbound.tag.clone(), Arc::new(outbound))
                .is_none(),
            "duplicate outbound tag"
        );
    }
    let default = outbounds
        .get(&config.route.final_outbound)
        .context("route.final references an unknown outbound")?;
    let mut routes = HashMap::new();
    for rule in &config.route.rules {
        ensure!(
            config
                .inbounds
                .iter()
                .any(|inbound| inbound.tag == rule.inbound),
            "route references unknown inbound {}",
            rule.inbound
        );
        let outbound = outbounds
            .get(&rule.outbound)
            .with_context(|| format!("unknown outbound {}", rule.outbound))?;
        ensure!(
            routes.insert(rule.inbound.as_str(), outbound).is_none(),
            "duplicate inbound route"
        );
    }
    let mut listeners: Vec<(String, Endpoint, _, _)> = Vec::new();
    for inbound in config.inbounds {
        ensure!(!inbound.tag.is_empty(), "inbound tag is empty");
        ensure!(
            listeners.iter().all(|(tag, ..)| *tag != inbound.tag),
            "duplicate inbound tag"
        );
        let address: SocketAddr = inbound
            .listen
            .address
            .parse()
            .context("inbound listen address must be numeric IP:port (IPv6 in brackets)")?;
        let accepted = match inbound.listen.protocol {
            Protocol::Fcp => rawtcp::listen(address, config.max_connections).await?,
            Protocol::UdpRetry => bail!("udp+retry is outbound only"),
            Protocol::Udp => udp::listen(address, config.max_connections).await?,
        };
        let outbound = Arc::clone(routes.get(inbound.tag.as_str()).unwrap_or(&default));
        listeners.push((inbound.tag, inbound.listen, accepted, outbound));
    }
    let slots = Arc::new(Semaphore::new(config.max_connections));
    let mut tasks = JoinSet::new();
    for (tag, endpoint, mut accepted, outbound) in listeners {
        info!(%tag, transport = %endpoint, "inbound listening");
        let slots = slots.clone();
        tasks.spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    Some(completed) = sessions.join_next() => {
                        if let Err(error) = completed {
                            warn!(%error, "forwarding task failed");
                        }
                    }
                    incoming = accepted.recv() => {
                        let Some(incoming) = incoming else {
                            break anyhow!("{endpoint} listener stopped");
                        };
                        let Ok(permit) = slots.clone().try_acquire_owned() else {
                            warn!(%tag, "connection limit reached");
                            continue;
                        };
                        let (tag, outbound) = (tag.clone(), outbound.clone());
                        sessions.spawn(async move {
                            let _permit = permit;
                            if let Err(error) = forward(&tag, &outbound, incoming).await {
                                warn!(inbound = %tag, error = %format!("{error:#}"), "forwarding failed");
                            }
                        });
                    }
                }
            }
        });
    }
    tokio::select! {
        () = shutdown => Ok(()),
        Some(stopped) = tasks.join_next() => Err(stopped?),
    }
}

#[allow(clippy::single_call_fn)]
async fn forward(tag: &str, outbound: &OutboundConfig, incoming: Pipe) -> Result<()> {
    let count = outbound.endpoints.len();
    let (mut index, mut endpoint, mut outgoing) = dial(outbound, 0, count).await?;
    let mut pending = None;
    let mut remaining = count;
    let mut idle_redials = 0;
    loop {
        let mut saw_traffic = false;
        let mut deadline = None;
        let mut replay = pending.take();
        let reason = loop {
            tokio::select! {
                _ = async {
                    if let Some(at) = deadline {
                        tokio::time::sleep_until(at).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break anyhow!("udp reply timeout"),
                received = async {
                    if replay.is_some() { replay.take() } else { incoming.recv().await }
                } => {
                    let Some(data) = received else {
                        info!(inbound = %tag, outbound = %endpoint, "datagram forwarding finished");
                        return Ok(());
                    };
                    saw_traffic = true;
                    let sent = outgoing.send(&data).await;
                    if matches!(endpoint.protocol, Protocol::UdpRetry) && pending.is_none() {
                        pending = Some(data);
                        deadline = Some(tokio::time::Instant::now() + Duration::from_millis(outbound.connect_timeout_ms));
                    }
                    if let Err(error) = sent {
                        break anyhow::Error::from(error);
                    }
                }
                received = outgoing.recv() => {
                    let Some(data) = received else {
                        break anyhow!("outbound datagram session closed");
                    };
                    pending = None;
                    deadline = None;
                    remaining = count;
                    incoming.send(&data).await?;
                }
            }
        };
        drop(outgoing);
        if pending.is_some() {
            remaining -= 1;
            if remaining == 0 {
                return Err(reason.context("no responsive outbound"));
            }
        } else {
            remaining = count;
        }
        idle_redials = if saw_traffic { 0 } else { idle_redials + 1 };
        if idle_redials > 3 {
            warn!(inbound = %tag, outbound = %endpoint, redials = idle_redials, "outbound session closed repeatedly without client traffic");
            return Err(reason.context("outbound datagram flow abandoned"));
        }
        info!(inbound = %tag, outbound = %endpoint, reason = %format!("{reason:#}"), "re-establishing outbound session");
        let mut failures = 0;
        let start = (index + 1) % count;
        (index, endpoint, outgoing) = loop {
            match dial(outbound, start, remaining).await {
                Ok((next, target, pipe)) => {
                    if pending.is_some() {
                        remaining -= (next + count - start) % count;
                    }
                    break (next, target, pipe);
                }
                Err(error) => {
                    failures += 1;
                    if failures >= 5 {
                        warn!(inbound = %tag, outbound = %endpoint, attempts = failures, "outbound re-dial failed; dropping datagram flow");
                        bail!("outbound re-dial failed {failures} times: {error:#}");
                    }
                    warn!(inbound = %tag, outbound = %endpoint, attempt = failures, error = %format!("{error:#}"), "outbound re-dial failed; retrying");
                    sleep(Duration::from_millis(500) * (1 << (failures - 1).min(3))).await;
                }
            }
        };
        info!(inbound = %tag, outbound = %endpoint, "outbound session re-established");
    }
}

async fn dial(
    outbound: &OutboundConfig,
    start: usize,
    limit: usize,
) -> Result<(usize, &Endpoint, Pipe)> {
    let connect_timeout = Duration::from_millis(outbound.connect_timeout_ms);
    let mut errors = Vec::new();
    for (index, endpoint) in outbound
        .endpoints
        .iter()
        .enumerate()
        .cycle()
        .skip(start)
        .take(limit)
    {
        let attempt = async {
            let mut attempts = JoinSet::new();
            for address in lookup_host(&endpoint.address)
                .await
                .with_context(|| format!("resolve {}", endpoint.address))?
                .take(16)
            {
                let protocol = endpoint.protocol;
                attempts.spawn(async move {
                    match protocol {
                        Protocol::Fcp => rawtcp::connect(address).await,
                        Protocol::Udp | Protocol::UdpRetry => udp::connect(address).await,
                    }
                });
            }
            let mut failures = Vec::new();
            while let Some(result) = attempts.join_next().await {
                match result {
                    Ok(Ok(pipe)) => return Ok(pipe),
                    Ok(Err(error)) => failures.push(format!("{error:#}")),
                    Err(error) => failures.push(error.to_string()),
                }
            }
            bail!("no address connected: {}", failures.join("; "))
        };
        let reason = match timeout(connect_timeout, attempt).await {
            Ok(Ok(pipe)) => {
                info!(transport = %endpoint, "outbound transport ready");
                return Ok((index, endpoint, pipe));
            }
            Ok(Err(error)) => format!("{error:#}"),
            Err(_) => format!("connect exceeded {connect_timeout:?}"),
        };
        warn!(transport = %endpoint, %reason, "transport failed; trying next");
        errors.push(format!("{endpoint}: {reason}"));
    }
    bail!("all outbound transports failed: {}", errors.join("; "))
}
