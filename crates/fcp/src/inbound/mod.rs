mod fcp;
mod udp;

use anyhow::{Context as _, Result, ensure};

use crate::{
    endpoint::{Endpoint, Protocol},
    transport::BoxDatagram,
};

#[derive(Debug)]
enum Listener {
    Fcp(fcp::Listener),
    Udp(udp::Listener),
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
        let listener = match endpoint.protocol {
            Protocol::Fcp => Listener::Fcp(fcp::Listener::bind(&endpoint, max_connections).await?),
            Protocol::Udp => Listener::Udp(udp::Listener::bind(&endpoint, max_connections).await?),
        };
        Ok(Self { endpoint, listener })
    }

    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub async fn accept(&mut self) -> Result<BoxDatagram> {
        match &mut self.listener {
            Listener::Fcp(listener) => listener.accept().await,
            Listener::Udp(listener) => listener.accept().await,
        }
    }
}

fn socket_address(endpoint: &Endpoint) -> Result<std::net::SocketAddr> {
    endpoint
        .address
        .parse()
        .context("inbound listen address must be numeric IP:port (IPv6 in brackets)")
}
