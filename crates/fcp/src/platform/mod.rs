use std::{io, net::SocketAddr};

use crate::rawtcp::fake_tcp::Segment;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
mod bsd;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
mod unsupported;
#[cfg(all(
    target_os = "windows",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
mod windows;

pub(crate) trait Wire: std::fmt::Debug + Send + Sync + 'static {
    fn send_packet(&self, packet: &[u8], dst: SocketAddr) -> io::Result<()>;

    fn recv_segment(&self) -> Option<Segment>;

    fn stop(&self);
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) use bsd::open_wire;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::open_wire;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
pub(crate) use unsupported::open_wire;
#[cfg(all(
    target_os = "windows",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) use windows::open_wire;
