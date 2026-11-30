use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

pub(crate) const RECV_BUFFER: usize = 65536;
pub(crate) const RETRY_DELAY: Duration = Duration::from_millis(10);

pub(crate) fn wildcard(address: SocketAddr) -> SocketAddr {
    if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    }
}
