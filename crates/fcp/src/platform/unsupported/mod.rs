use std::{io, net::SocketAddr};

use anyhow::{Result, bail};

use crate::rawtcp::fake_tcp::Segment;

pub(crate) enum Wire {}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(_local: SocketAddr, _remote: SocketAddr) -> Result<Self> {
        bail!("FCP is not supported on this platform")
    }

    pub(crate) const fn send_packet(&self, _packet: &[u8], _dst: SocketAddr) -> io::Result<()> {
        match *self {}
    }

    pub(crate) const fn capture(&self, _deliver: impl FnMut(Segment) -> bool) {
        match *self {}
    }

    pub(crate) const fn stop(&self) {
        match *self {}
    }
}
