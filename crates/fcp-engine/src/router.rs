use std::{collections::HashMap, io, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::{io::copy_bidirectional, sync::Semaphore, task::JoinSet, time::sleep};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::Config;
use fcp::{
    endpoint::Protocol,
    inbound::Inbound,
    outbound::{Io, Outbound},
};

enum DatagramExit {
    Finished,
    Failed(anyhow::Error),
    Reconnect(anyhow::Error),
}

pub async fn run(config: Config, shutdown: CancellationToken) -> Result<()> {
    ensure!(
        (1..=65536).contains(&config.max_connections),
        "max_connections must be between 1 and 65536"
    );
    ensure!(!config.inbounds.is_empty(), "inbounds is empty");
    let mut outbounds = HashMap::new();
    for outbound in &config.outbounds {
        ensure!(!outbound.tag.is_empty(), "outbound tag is empty");
        ensure!(
            !outbound.endpoints.is_empty(),
            "outbound {} has no endpoints",
            outbound.tag
        );
        let dialer = Arc::new(Outbound::new(
            outbound.endpoints.clone(),
            Duration::from_millis(outbound.connect_timeout_ms),
        )?);
        ensure!(
            outbounds.insert(outbound.tag.clone(), dialer).is_none(),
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
            routes
                .insert(rule.inbound.clone(), Arc::clone(outbound))
                .is_none(),
            "duplicate inbound route"
        );
    }
    let mut listeners = HashMap::new();
    for inbound in config.inbounds {
        ensure!(!inbound.tag.is_empty(), "inbound tag is empty");
        ensure!(
            !listeners.contains_key(&inbound.tag),
            "duplicate inbound tag"
        );
        let outbound = routes.get(&inbound.tag).unwrap_or(default);
        let listener = Inbound::bind(inbound.listen, config.max_connections).await?;
        listeners.insert(inbound.tag, (listener, Arc::clone(outbound)));
    }
    let slots = Arc::new(Semaphore::new(config.max_connections));
    let stopping = CancellationToken::new();
    let mut tasks = JoinSet::new();
    for (tag, (mut listener, outbound)) in listeners {
        info!(%tag, transport = %listener.endpoint(), "inbound listening");
        let slots = slots.clone();
        let stopping = stopping.clone();
        tasks.spawn(async move {
            let mut sessions = JoinSet::new();
            let result = loop {
                tokio::select! {
                    _ = stopping.cancelled() => break Ok(()),
                    completed = sessions.join_next(), if !sessions.is_empty() => {
                        if let Some(Err(error)) = completed {
                            warn!(%error, "forwarding task failed");
                        }
                    }
                    accepted = listener.accept() => {
                        let incoming = match accepted {
                            Ok(incoming) => incoming,
                            Err(error) => break Err(error),
                        };
                        let Ok(permit) = slots.clone().try_acquire_owned() else {
                            warn!(%tag, "connection limit reached");
                            continue;
                        };
                        let outbound = outbound.clone();
                        let tag = tag.clone();
                        let stopping = stopping.clone();
                        sessions.spawn(async move {
                            let _permit = permit;
                            let result = async {
                                let connected = outbound
                                    .dial_for(matches!(&incoming, Io::Datagram(_)))
                                    .await?;
                                match (incoming, connected.io) {
                                    (Io::Stream(mut incoming), Io::Stream(mut outgoing)) => {
                                        let (sent, received) =
                                            copy_bidirectional(&mut incoming, &mut outgoing).await?;
                                        info!(inbound = %tag, outbound = %connected.endpoint, sent, received, "forwarding finished");
                                    }
                                    (Io::Datagram(mut incoming), Io::Datagram(mut outgoing)) => {
                                        let mut endpoint = connected.endpoint;
                                        let mut idle_redials = 0;
                                        let outcome = 'sessions: loop {
                                            let reconnectable = endpoint.protocol != Protocol::Raw;
                                            let mut saw_traffic = false;
                                            let exit = 'forward: loop {
                                                tokio::select! {
                                                    received = incoming.recv() => match received {
                                                        Ok(Some(data)) => {
                                                            saw_traffic = true;
                                                            if let Err(error) = outgoing.send(data).await {
                                                                if error.kind() == io::ErrorKind::InvalidInput {
                                                                    debug!(%error, "dropping undeliverable datagram");
                                                                } else {
                                                                    break 'forward DatagramExit::Reconnect(error.into());
                                                                }
                                                            }
                                                        }
                                                        Ok(None) => break 'forward DatagramExit::Finished,
                                                        Err(error) => break 'forward DatagramExit::Failed(error.into()),
                                                    },
                                                    received = outgoing.recv() => match received {
                                                        Ok(Some(data)) => {
                                                            if let Err(error) = incoming.send(data).await {
                                                                if error.kind() == io::ErrorKind::InvalidInput {
                                                                    debug!(%error, "dropping undeliverable datagram");
                                                                } else {
                                                                    break 'forward DatagramExit::Failed(error.into());
                                                                }
                                                            }
                                                        }
                                                        Ok(None) if reconnectable => {
                                                            break 'forward DatagramExit::Reconnect(anyhow!("outbound datagram session closed"));
                                                        }
                                                        Ok(None) => break 'forward DatagramExit::Finished,
                                                        Err(error) if reconnectable => {
                                                            break 'forward DatagramExit::Reconnect(error.into());
                                                        }
                                                        Err(error) => break 'forward DatagramExit::Failed(error.into()),
                                                    },
                                                }
                                            };
                                            match exit {
                                                DatagramExit::Finished => {
                                                    drop(incoming.shutdown().await);
                                                    drop(outgoing.shutdown().await);
                                                    info!(inbound = %tag, outbound = %endpoint, "datagram forwarding finished");
                                                    break Ok(());
                                                }
                                                DatagramExit::Failed(error) => {
                                                    drop(incoming.shutdown().await);
                                                    drop(outgoing.shutdown().await);
                                                    break Err(error);
                                                }
                                                DatagramExit::Reconnect(reason) => {
                                                    drop(outgoing.shutdown().await);
                                                    idle_redials = if saw_traffic {
                                                        0
                                                    } else {
                                                        idle_redials + 1
                                                    };
                                                    if idle_redials > 3 {
                                                        warn!(inbound = %tag, outbound = %endpoint, redials = idle_redials, "outbound session closed repeatedly without client traffic");
                                                        drop(incoming.shutdown().await);
                                                        break Err(reason.context("outbound datagram flow abandoned"));
                                                    }
                                                    info!(inbound = %tag, outbound = %endpoint, reason = %format!("{reason:#}"), "re-establishing outbound session");
                                                    let mut failures = 0;
                                                    loop {
                                                        let dialed = tokio::select! {
                                                            _ = stopping.cancelled() => {
                                                                drop(incoming.shutdown().await);
                                                                break 'sessions Ok(());
                                                            }
                                                            dialed = outbound.dial_for(true) => dialed,
                                                        };
                                                        match dialed {
                                                            Ok(next) => {
                                                                endpoint = next.endpoint;
                                                                let Io::Datagram(pipe) = next.io
                                                                else {
                                                                    bail!("datagram dial returned a stream transport")
                                                                };
                                                                outgoing = pipe;
                                                                info!(inbound = %tag, outbound = %endpoint, "outbound session re-established");
                                                                continue 'sessions;
                                                            }
                                                            Err(error) => {
                                                                failures += 1;
                                                                if failures >= 5 {
                                                                    warn!(inbound = %tag, outbound = %endpoint, attempts = failures, "outbound re-dial failed; dropping datagram flow");
                                                                    drop(incoming.shutdown().await);
                                                                    break 'sessions Err(anyhow!("outbound re-dial failed {failures} times: {error:#}"));
                                                                }
                                                                warn!(inbound = %tag, outbound = %endpoint, attempt = failures, error = %format!("{error:#}"), "outbound re-dial failed; retrying");
                                                                let backoff =
                                                                    Duration::from_millis(500) * (1 << (failures - 1).min(3));
                                                                tokio::select! {
                                                                    _ = stopping.cancelled() => {
                                                                        drop(incoming.shutdown().await);
                                                                        break 'sessions Ok(());
                                                                    }
                                                                    _ = sleep(backoff) => {}
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        };
                                        outcome?;
                                    }
                                    _ => bail!("stream and datagram transports cannot be combined"),
                                }
                                Ok(())
                            }.await;
                            if let Err(error) = result {
                                warn!(inbound = %tag, error = %format!("{error:#}"), "forwarding failed");
                            }
                        });
                    }
                }
            };
            sessions.abort_all();
            while sessions.join_next().await.is_some() {}
            result
        });
    }
    let result = tokio::select! {
        _ = shutdown.cancelled() => Ok(()),
        completed = tasks.join_next() => {
            match completed.context("all inbound listeners stopped")? {
                Ok(Err(error)) => Err(error),
                Ok(Ok(())) => Err(anyhow!("inbound listener stopped")),
                Err(error) => Err(error.into()),
            }
        }
    };
    stopping.cancel();
    while tasks.join_next().await.is_some() {}
    result
}
