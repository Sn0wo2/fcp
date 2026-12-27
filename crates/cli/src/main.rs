#![forbid(unsafe_code)]

use std::collections::HashMap;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use fcp::{
    config::{Config, InboundConfig, OutboundConfig, RouteConfig, RouteRule},
    router::run,
};

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("outbound timeout must be OUTBOUND=MILLISECONDS")]
    InvalidTimeout,
    #[error("duplicate outbound timeout for {0}")]
    DuplicateTimeout(String),
    #[error("outbound timeout references an unknown tag")]
    UnknownTimeoutTag,
    #[error("route must be INBOUND=OUTBOUND")]
    InvalidRoute,
}

#[derive(Parser)]
#[command(
    version,
    about = "Native TCP, FCP fake-TCP and UDP datagram transports with ordered fallback",
    after_help = "FCP uses raw TCP/IP packets. Linux and rooted Android require root or CAP_NET_RAW plus firewall rules to suppress kernel RSTs. macOS and BSD require raw-packet privileges, libpcap and PF rules. Jailbroken iOS needs a root daemon, libpcap/BPF and PF rules. Windows requires elevated privileges and matching WinDivert files, including ARM64 builds on ARM64. To fall back to UDP when FCP is unavailable, add both endpoints to one outbound tag in priority order."
)]
#[allow(clippy::struct_excessive_bools)]
struct Cli {
    #[arg(long, help = "Linux TCP Fast Open listener")]
    tfo: bool,
    #[arg(long, help = "Linux TCP mptcp")]
    mptcp: bool,
    #[arg(long, help = "Linux TCP splice")]
    splice: bool,
    #[arg(long)]
    tcp_nodelay: bool,
    #[arg(long)]
    keepalive_secs: Option<std::num::NonZeroU32>,
    #[arg(long)]
    recv_buffer: Option<std::num::NonZeroU32>,
    #[arg(long)]
    send_buffer: Option<std::num::NonZeroU32>,
    #[arg(long, help = "FCP path MTU in bytes (default: 1500)")]
    path_mtu: Option<u16>,
    #[cfg(target_os = "linux")]
    #[arg(
        long,
        alias = "bpf",
        help = "Use eBPF instead of classic BPF for FCP receive filtering"
    )]
    ebpf: bool,
    #[arg(
        long,
        required = true,
        help = "Inbound endpoint, optionally TAG=ENDPOINT. Repeat for multiple listeners. Use fcp+repair:// on both ends for one retransmission per missing datagram using reverse traffic. First, last, empty and one-way datagrams may remain lost."
    )]
    inbound: Vec<String>,
    #[arg(
        long,
        required = true,
        help = "Outbound endpoint, optionally TAG=ENDPOINT. Repeat a tag in fallback order. Append +retry to fcp, fcp+repair or udp to replay the first datagram on the next endpoint if the first reply times out. Use +retry and +repair only for replay-safe traffic."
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
        .try_init()
        .map_err(anyhow::Error::from_boxed)?;
    let config = Cli::parse().into_config()?;
    let signal = tokio::spawn(async {
        #[cfg(unix)]
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
        drop(tokio::signal::ctrl_c().await);
    });
    run(config, async { signal.await.unwrap_or_default() }).await?;
    Ok(())
}

impl Cli {
    fn into_config(self) -> Result<Config> {
        let Self {
            tfo,
            mptcp,
            splice,
            tcp_nodelay,
            keepalive_secs,
            recv_buffer,
            send_buffer,
            #[cfg(target_os = "linux")]
            ebpf,
            path_mtu,
            inbound,
            outbound,
            route,
            final_outbound,
            connect_timeout_ms,
            outbound_timeout_ms,
            max_connections,
        } = self;
        if let Some(mtu) = path_mtu {
            fcp::config::set_path_mtu(mtu)?;
        }
        #[cfg(target_os = "linux")]
        if ebpf {
            fcp::config::enable_socket_ebpf();
        }
        let inbounds = inbound
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                let (tag, address) = value.split_once('=').map_or_else(
                    || (format!("in-{index}"), value.as_str()),
                    |(tag, address)| (tag.to_owned(), address),
                );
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
            let (tag, timeout) = value.split_once('=').context(CliError::InvalidTimeout)?;
            ensure!(
                timeouts.insert(tag.to_owned(), timeout.parse()?).is_none(),
                CliError::DuplicateTimeout(tag.to_owned())
            );
        }
        for outbound in &mut outbounds {
            if let Some(timeout) = timeouts.remove(&outbound.tag) {
                outbound.connect_timeout_ms = timeout;
            }
        }
        ensure!(timeouts.is_empty(), CliError::UnknownTimeoutTag);
        Ok(Config {
            network: fcp::config::Network {
                tfo,
                mptcp,
                splice,
                tcp_nodelay,
                keepalive_secs,
                recv_buffer,
                send_buffer,
            },
            inbounds,
            route: RouteConfig {
                rules: route
                    .into_iter()
                    .map(|value| {
                        let (inbound, outbound) =
                            value.split_once('=').context(CliError::InvalidRoute)?;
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
        })
    }
}
