use std::{io, net::SocketAddr, sync::Arc};

use crate::{TransportError, config::Network, rawtcp::fake_tcp::Segment};

pub(crate) enum Wire {}
pub(crate) enum Capture {}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(
        _local: SocketAddr,
        _remote: SocketAddr,
        _network: Network,
    ) -> Result<(Arc<Self>, Capture), TransportError> {
        Err(TransportError::Platform(
            "FCP is not supported on this platform".into(),
        ))
    }

    #[allow(clippy::unused_async)]
    pub(crate) async fn send_packet(
        &self,
        _packet: &[u8],
        _payload: &[u8],
        _src: SocketAddr,
        _dst: SocketAddr,
    ) -> io::Result<()> {
        match *self {}
    }
}

impl Capture {
    #[allow(clippy::unused_async)]
    pub(crate) async fn recv(&mut self) -> Option<Segment> {
        match *self {}
    }
}
