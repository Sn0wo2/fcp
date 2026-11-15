use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::net::UdpSocket;

use crate::wire::{FAKE_HEADER_LEN, FakeShape};

pub(crate) const FORBIDDEN_CHARS: [char; 8] = ['/', '?', '#', '@', ' ', '\t', '\r', '\n'];
pub(crate) const UDP_BUFFER: usize = 65536;
pub(crate) const SEND_RETRY_LIMIT: u32 = 300;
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

pub(crate) fn seal_send(socket: &UdpSocket, peer: SocketAddr, shape: &FakeShape, frame: &[u8]) {
    let mut datagram = Vec::with_capacity(FAKE_HEADER_LEN + frame.len());
    shape.seal(frame, &mut datagram);
    drop(socket.try_send_to(&datagram, peer));
}

pub(crate) fn route_mtu(peer: SocketAddr) -> u32 {
    let Ok(socket) = std::net::UdpSocket::bind(wildcard(peer))
        .and_then(|socket| socket.connect(peer).map(|()| socket))
    else {
        return crate::DEFAULT_PATH_MTU;
    };
    mtu_of(&socket).unwrap_or(crate::DEFAULT_PATH_MTU)
}

pub(crate) fn mtu_of(socket: &std::net::UdpSocket) -> Option<u32> {
    let ipv6 = socket.local_addr().ok()?.is_ipv6();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let estimate = if ipv6 {
            rustix::net::sockopt::ipv6_mtu(socket)
        } else {
            rustix::net::sockopt::ip_mtu(socket)
        };
        estimate.ok().filter(|mtu| *mtu > 0)
    }
    #[cfg(target_os = "windows")]
    {
        use std::mem::size_of;
        use std::os::windows::io::AsRawSocket;
        use windows::Win32::Networking::WinSock::{
            IP_MTU, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU, SOCKET, getsockopt,
        };
        let (level, option) = if ipv6 {
            (IPPROTO_IPV6.0, IPV6_MTU)
        } else {
            (IPPROTO_IP.0, IP_MTU)
        };
        let mut mtu = 0_i32;
        let mut length = size_of::<u32>() as i32;
        let result = unsafe {
            getsockopt(
                SOCKET(socket.as_raw_socket() as usize),
                level,
                option,
                windows::core::PSTR(std::ptr::from_mut(&mut mtu).cast::<u8>()),
                &mut length,
            )
        };
        (result == 0)
            .then_some(mtu)
            .and_then(|mtu| u32::try_from(mtu).ok())
            .filter(|mtu| *mtu > 0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
    {
        let _ = ipv6;
        None
    }
}
