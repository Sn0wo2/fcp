use std::net::SocketAddr;

use anyhow::{Result, bail};

use crate::transport::BoxDatagram;

#[derive(Debug)]
pub(crate) struct Listener;

impl Listener {
    pub(crate) fn bind(_address: SocketAddr, _max_connections: usize) -> Result<Self> {
        bail!("FCP is not supported on this platform")
    }

    #[allow(clippy::needless_pass_by_ref_mut, clippy::unused_async)]
    pub(crate) async fn accept(&mut self) -> Result<BoxDatagram> {
        bail!("FCP is not supported on this platform")
    }
}

#[allow(clippy::unused_async)]
pub(crate) async fn connect(_address: SocketAddr) -> Result<BoxDatagram> {
    bail!("FCP is not supported on this platform")
}
