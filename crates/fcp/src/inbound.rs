use anyhow::{Context, Result, bail, ensure};

use crate::{
    endpoint::{Endpoint, Protocol},
    outbound::Io,
    raw, rawtcp, udpedge, unreliable,
};

#[derive(Debug)]
enum Listener {
    Unreliable(unreliable::Listener),
    Udp(udpedge::InboundListener),
    Fcp(rawtcp::Listener),
    Raw(raw::Listener),
}

#[derive(Debug)]
pub struct Inbound {
    endpoint: Endpoint,
    listener: Listener,
}

impl Inbound {
    pub async fn bind(endpoint: Endpoint, max_connections: usize) -> Result<Self> {
        ensure!(
            (1..=65536).contains(&max_connections),
            "max_connections must be between 1 and 65536"
        );
        let listener = if endpoint.protocol == Protocol::Raw {
            Listener::Raw(raw::Listener::bind(&endpoint.address, max_connections)?)
        } else {
            let address = endpoint
                .address
                .parse()
                .context("inbound listen address must be numeric IP:port (IPv6 in brackets)")?;
            match endpoint.protocol {
                Protocol::Fcp => Listener::Fcp(
                    tokio::task::spawn_blocking(move || {
                        rawtcp::Listener::bind(address, max_connections)
                    })
                    .await
                    .context("fcp listener task panicked")??,
                ),
                Protocol::Fudp => Listener::Unreliable(
                    unreliable::Listener::bind(address, max_connections).await?,
                ),
                Protocol::Udp => {
                    Listener::Udp(udpedge::InboundListener::bind(address, max_connections).await?)
                }
                Protocol::Raw => {
                    bail!("raw endpoints require an application embedding the fcp library")
                }
            }
        };
        Ok(Self { endpoint, listener })
    }

    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub async fn accept(&mut self) -> Result<Io> {
        match &mut self.listener {
            Listener::Unreliable(listener) => Ok(Io::Datagram(listener.accept().await?)),
            Listener::Udp(listener) => Ok(Io::Datagram(listener.accept().await?)),
            Listener::Fcp(listener) => Ok(Io::Datagram(listener.accept().await?)),
            Listener::Raw(listener) => listener.accept().await,
        }
    }
}
