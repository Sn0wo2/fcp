#![allow(clippy::single_call_fn)]

use anyhow::Result;

use crate::{endpoint::Endpoint, transport::BoxDatagram, udpedge};

#[derive(Debug)]
pub(super) struct Listener(udpedge::InboundListener);

impl Listener {
    pub(super) async fn bind(endpoint: &Endpoint, max_connections: usize) -> Result<Self> {
        let address = super::socket_address(endpoint)?;
        Ok(Self(
            udpedge::InboundListener::bind(address, max_connections).await?,
        ))
    }

    pub(super) async fn accept(&mut self) -> Result<BoxDatagram> {
        self.0.accept().await
    }
}
