use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

pub(crate) const FORBIDDEN_CHARS: [char; 8] = ['/', '?', '#', '@', ' ', '\t', '\r', '\n'];
pub(crate) const UDP_BUFFER: usize = 65536;
pub(crate) const SEND_RETRY_DELAY: Duration = Duration::from_millis(10);

pub(crate) const fn wildcard(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(
        if address.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        },
        0,
    )
}
