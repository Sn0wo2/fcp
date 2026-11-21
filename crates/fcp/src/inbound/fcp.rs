#![allow(clippy::single_call_fn)]

use anyhow::{Context as _, Result};

use crate::{endpoint::Endpoint, rawtcp, transport::BoxDatagram};

#[derive(Debug)]
pub(super) struct Listener(rawtcp::Listener);

impl Listener {
    pub(super) async fn bind(endpoint: &Endpoint, max_connections: usize) -> Result<Self> {
        let address = super::socket_address(endpoint)?;
        Ok(Self(
            tokio::task::spawn_blocking(move || rawtcp::Listener::bind(address, max_connections))
                .await
                .context("fcp listener task panicked")??,
        ))
    }

    pub(super) async fn accept(&mut self) -> Result<BoxDatagram> {
        self.0.accept().await
    }
}
