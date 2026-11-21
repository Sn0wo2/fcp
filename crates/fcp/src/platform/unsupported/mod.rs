use std::{net::SocketAddr, sync::Arc};

use anyhow::{Result, bail};

use super::Wire;

pub(crate) fn open_wire(_local: SocketAddr, _remote: SocketAddr) -> Result<Arc<dyn Wire>> {
    bail!("FCP is not supported on this platform")
}
