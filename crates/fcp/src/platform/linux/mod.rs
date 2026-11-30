use std::{
    ffi::c_void,
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::AsRawFd,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow};
use etherparse::SlicedPacket;
#[cfg(target_os = "linux")]
use socket2::SockFilter;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::{
    rawtcp::fake_tcp::{self, Segment},
    utils::{RECV_BUFFER, RETRY_DELAY},
};

pub(crate) struct Wire {
    send_socket: Socket,
    capture_socket: Socket,
    stopped: AtomicBool,
    port: u16,
    ipv6: bool,
}

fn privilege_context(error: io::Error, what: &'static str) -> anyhow::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        anyhow!("FCP requires root/CAP_NET_RAW privileges to open the {what}: {error}")
    } else {
        anyhow::Error::new(error).context(format!("failed to open the FCP {what}"))
    }
}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(local: SocketAddr, _remote: SocketAddr) -> Result<Self> {
        let ipv6 = local.is_ipv6();
        let port = local.port();
        let send_socket = Socket::new(
            if ipv6 { Domain::IPV6 } else { Domain::IPV4 },
            Type::RAW,
            Some(Protocol::from(libc::IPPROTO_RAW)),
        )
        .map_err(|error| privilege_context(error, "raw send socket"))?;
        if ipv6 {
            send_socket
                .set_header_included_v6(true)
                .context("failed to set IPV6_HDRINCL")?;
        } else {
            send_socket
                .set_header_included_v4(true)
                .context("failed to set IP_HDRINCL")?;
        }

        let ethernet_protocol = u16::try_from(if ipv6 {
            libc::ETH_P_IPV6
        } else {
            libc::ETH_P_IP
        })
        .context("invalid Ethernet protocol")?;
        let capture_socket = Socket::new(
            Domain::from(libc::AF_PACKET),
            Type::DGRAM,
            Some(Protocol::from(i32::from(ethernet_protocol.to_be()))),
        )
        .map_err(|error| privilege_context(error, "packet capture socket"))?;
        capture_socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .context("failed to set the FCP capture timeout")?;

        #[cfg(target_os = "linux")]
        {
            const LD_HALF: u16 = (libc::BPF_LD | libc::BPF_H | libc::BPF_ABS) as u16;
            const JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
            const RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
            let (protocol_offset, source_port_offset, destination_port_offset) =
                if ipv6 { (6, 40, 42) } else { (9, 20, 22) };
            let program = [
                SockFilter::new(
                    (libc::BPF_LD | libc::BPF_B | libc::BPF_ABS) as u16,
                    0,
                    0,
                    protocol_offset,
                ),
                SockFilter::new(JEQ_K, 0, 5, libc::IPPROTO_TCP as u32),
                SockFilter::new(LD_HALF, 0, 0, source_port_offset),
                SockFilter::new(JEQ_K, 2, 0, u32::from(port)),
                SockFilter::new(LD_HALF, 0, 0, destination_port_offset),
                SockFilter::new(JEQ_K, 0, 1, u32::from(port)),
                SockFilter::new(RET_K, 0, 0, 262_144),
                SockFilter::new(RET_K, 0, 0, 0),
            ];
            capture_socket
                .attach_filter(&program)
                .context("failed to attach the FCP BPF filter")?;
        }

        Ok(Self {
            send_socket,
            capture_socket,
            stopped: AtomicBool::new(false),
            port,
            ipv6,
        })
    }

    pub(crate) fn send_packet(&self, packet: &[u8], dst: SocketAddr) -> io::Result<()> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FCP wire stopped",
            ));
        }
        if dst.is_ipv6() != self.ipv6 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FCP packet and destination address families do not match",
            ));
        }
        let mut destination = dst;
        if self.ipv6 {
            destination.set_port(libc::IPPROTO_TCP as u16);
        }
        self.send_socket
            .send_to(packet, &SockAddr::from(destination))?;
        Ok(())
    }

    pub(crate) fn capture(&self, mut deliver: impl FnMut(Segment) -> bool) {
        let mut buffer = vec![0_u8; RECV_BUFFER];
        while !self.stopped.load(Ordering::Relaxed) {
            let mut source: libc::sockaddr_ll = unsafe { zeroed() };
            let mut source_len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let received = unsafe {
                libc::recvfrom(
                    self.capture_socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast::<c_void>(),
                    buffer.len(),
                    0,
                    ptr::from_mut(&mut source).cast::<libc::sockaddr>(),
                    &mut source_len,
                )
            };
            let Ok(received) = usize::try_from(received) else {
                if !matches!(
                    io::Error::last_os_error().kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    thread::sleep(RETRY_DELAY);
                }
                continue;
            };
            let scope = u32::try_from(source.sll_ifindex).unwrap_or(0);
            if let Some(segment) = buffer
                .get(..received)
                .and_then(|packet| SlicedPacket::from_ip(packet).ok())
                .and_then(|sliced| fake_tcp::segment_from_sliced(&sliced, scope))
                && (segment.src.port() == self.port || segment.dst.port() == self.port)
                && !deliver(segment)
            {
                return;
            }
        }
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}
