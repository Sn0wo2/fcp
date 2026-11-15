use std::collections::HashMap;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use fcp::endpoint::Protocol;
use fcp_engine::config::{Config, InboundConfig, OutboundConfig, RouteConfig, RouteRule};
use fcp_engine::router::run;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    version,
    about = "Inbound/outbound FCP fake-TCP, FUDP-over-UDP and UDP datagram transports with ordered fallback; raw handoff is available to embedding applications",
    after_help = "FCP sends raw TCP/IP packets. Linux and rooted Android need root/CAP_NET_RAW and firewall rules to suppress kernel RSTs; macOS/BSD need raw-packet privileges, libpcap and PF rules; jailbroken iOS needs a root daemon, libpcap/BPF and PF rules; Windows x86/x64 need Administrator and matching WinDivert files, while ARM64 needs ARM64-built WinDivert.dll and WinDivert64.sys. To fall back to legacy UDP framing when FCP is unavailable, add both endpoints to one outbound tag in priority order."
)]
struct Cli {
    #[arg(
        long,
        required = true,
        help = "Inbound endpoint, optionally TAG=ENDPOINT; repeat for multiple listeners"
    )]
    inbound: Vec<String>,
    #[arg(
        long,
        required = true,
        help = "Outbound endpoint, optionally TAG=ENDPOINT; repeat each tag in fallback order (e.g. out=fcp://host:443 then out=fudp://host:443); FUDP datagrams are limited by the discovered path MTU (1449 bytes on a default 1500-MTU IPv4 path, 1429 on IPv6)"
    )]
    outbound: Vec<String>,
    #[arg(long, value_name = "INBOUND=OUTBOUND")]
    route: Vec<String>,
    #[arg(long)]
    final_outbound: Option<String>,
    #[arg(long, default_value_t = 3000)]
    connect_timeout_ms: u64,
    #[arg(long, value_name = "OUTBOUND=MILLISECONDS")]
    outbound_timeout_ms: Vec<String>,
    #[arg(long, default_value_t = 128)]
    max_connections: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let Cli {
        inbound,
        outbound,
        route,
        final_outbound,
        connect_timeout_ms,
        outbound_timeout_ms,
        max_connections,
    } = Cli::parse();
    let inbounds = inbound
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let (tag, address) = value
                .split_once('=')
                .map_or((format!("in-{index}"), value.as_str()), |(tag, address)| {
                    (tag.to_owned(), address)
                });
            Ok(InboundConfig {
                tag,
                listen: address.parse()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut outbounds: Vec<OutboundConfig> = Vec::new();
    for value in outbound {
        let (tag, address) = value.split_once('=').unwrap_or(("out", value.as_str()));
        let endpoint = address.parse()?;
        if let Some(outbound) = outbounds.iter_mut().find(|outbound| outbound.tag == tag) {
            outbound.endpoints.push(endpoint);
        } else {
            outbounds.push(OutboundConfig {
                tag: tag.to_owned(),
                endpoints: vec![endpoint],
                connect_timeout_ms,
            });
        }
    }
    let mut timeouts = HashMap::new();
    for value in outbound_timeout_ms {
        let (tag, timeout) = value
            .split_once('=')
            .context("outbound timeout must be OUTBOUND=MILLISECONDS")?;
        ensure!(
            timeouts.insert(tag.to_owned(), timeout.parse()?).is_none(),
            "duplicate outbound timeout for {tag}"
        );
    }
    for outbound in &mut outbounds {
        if let Some(timeout) = timeouts.remove(&outbound.tag) {
            outbound.connect_timeout_ms = timeout;
        }
    }
    ensure!(
        timeouts.is_empty(),
        "outbound timeout references an unknown tag"
    );
    ensure!(
        inbounds
            .iter()
            .map(|inbound| &inbound.listen)
            .chain(outbounds.iter().flat_map(|outbound| &outbound.endpoints))
            .all(|endpoint| endpoint.protocol != Protocol::Raw),
        "raw endpoints require an application embedding the fcp library"
    );
    let config = Config {
        inbounds,
        route: RouteConfig {
            rules: route
                .into_iter()
                .map(|value| {
                    let (inbound, outbound) = value
                        .split_once('=')
                        .context("route must be INBOUND=OUTBOUND")?;
                    Ok(RouteRule {
                        inbound: inbound.to_owned(),
                        outbound: outbound.to_owned(),
                    })
                })
                .collect::<Result<_>>()?,
            final_outbound: final_outbound.unwrap_or_else(|| {
                outbounds
                    .first()
                    .map_or_else(Default::default, |outbound| outbound.tag.clone())
            }),
        },
        outbounds,
        max_connections,
    };
    let shutdown = CancellationToken::new();
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            #[cfg(unix)]
            {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut terminate) => {
                        tokio::select! {
                            _ = terminate.recv() => {}
                            _ = tokio::signal::ctrl_c() => {}
                        }
                    }
                    Err(_) => {
                        tokio::signal::ctrl_c().await.ok();
                    }
                }
            }
            #[cfg(not(unix))]
            tokio::signal::ctrl_c().await.ok();
            shutdown.cancel();
        }
    });
    run(config, shutdown).await
}
