use std::{fmt, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use parking_lot::Mutex;
use tokio::{
    net::{UdpSocket, lookup_host},
    task::JoinSet,
    time::{sleep, timeout},
};
use tracing::{info, trace, warn};

use crate::{
    endpoint::{Endpoint, Protocol},
    rawtcp,
    transport::{BoxDatagram, DgRecv, UdpPipe},
    utils::{UDP_BUFFER, wildcard},
};

#[derive(Debug)]
pub struct Outbound {
    endpoints: Vec<Endpoint>,
    connect_timeout: Duration,
}

#[non_exhaustive]
pub struct Connected {
    pub endpoint: Endpoint,
    pub io: BoxDatagram,
}

impl fmt::Debug for Connected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connected")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl Outbound {
    pub fn new(endpoints: Vec<Endpoint>, connect_timeout: Duration) -> Result<Self> {
        ensure!(!endpoints.is_empty(), "outbound endpoints is empty");
        ensure!(
            !connect_timeout.is_zero(),
            "connect timeout must be positive"
        );
        Ok(Self {
            endpoints,
            connect_timeout,
        })
    }

    pub async fn dial_for(&self) -> Result<Connected> {
        let mut errors = Vec::new();
        for endpoint in &self.endpoints {
            let attempt = async {
                let addresses = lookup_host(&endpoint.address)
                    .await
                    .with_context(|| format!("resolve {}", endpoint.address))?;
                let mut attempts = JoinSet::new();
                for address in addresses.take(16) {
                    let protocol = endpoint.protocol;
                    attempts.spawn(async move {
                        anyhow::Ok(match protocol {
                            Protocol::Fcp => rawtcp::connect(address).await?,
                            Protocol::Udp => {
                                let socket = Arc::new(
                                    UdpSocket::bind(wildcard(address))
                                        .await
                                        .context("failed to bind udp outbound socket")?,
                                );
                                socket.connect(address).await?;
                                let recv = DgRecv::new();
                                let pump = tokio::spawn({
                                    let socket = socket.clone();
                                    let recv = recv.clone();
                                    async move {
                                        let mut buffer = vec![0; UDP_BUFFER];
                                        loop {
                                            match socket.recv_from(&mut buffer).await {
                                                #[allow(clippy::indexing_slicing)]
                                                Ok((size, from)) if from == address => {
                                                    recv.push(buffer[..size].to_vec());
                                                }
                                                Ok(_) => {}
                                                Err(error) => {
                                                    trace!(%error, "udp pipe recv error");
                                                    sleep(Duration::from_millis(10)).await;
                                                }
                                            }
                                        }
                                    }
                                });
                                Box::new(UdpPipe {
                                    socket,
                                    peer: address,
                                    recv,
                                    pump: Mutex::new(Some(pump)),
                                })
                            }
                        })
                    });
                }
                let mut failures = Vec::new();
                while let Some(result) = attempts.join_next().await {
                    match result {
                        Ok(Ok(io)) => return Ok(io),
                        Ok(Err(error)) => failures.push(format!("{error:#}")),
                        Err(error) => failures.push(error.to_string()),
                    }
                }
                bail!("no address connected: {}", failures.join("; "))
            };
            let reason = match timeout(self.connect_timeout, attempt).await {
                Ok(Ok(io)) => {
                    info!(transport = %endpoint, "outbound transport ready");
                    return Ok(Connected {
                        endpoint: endpoint.clone(),
                        io,
                    });
                }
                Ok(Err(error)) => format!("{error:#}"),
                Err(_) => format!("connect exceeded {:?}", self.connect_timeout),
            };
            warn!(transport = %endpoint, %reason, "transport failed; trying next");
            errors.push(format!("{endpoint}: {reason}"));
        }
        bail!("all outbound transports failed: {}", errors.join("; "))
    }
}
