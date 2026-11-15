use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context as _, Result, anyhow};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::net::{RecvFlags, recvfrom};
#[cfg(target_os = "linux")]
use socket2::SockFilter;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::{
    rawtcp::{Segment, Wire, fake_tcp},
    utils::{SEND_RETRY_DELAY, UDP_BUFFER},
};

#[derive(Debug)]
pub(crate) struct WireImpl {
    send_socket: Socket,
    capture_socket: Socket,
    stopped: AtomicBool,
    port: u16,
    ipv6: bool,
}

fn privilege_context(error: io::Error, what: &'static str) -> anyhow::Error {
    if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
        anyhow!("FCP requires root/CAP_NET_RAW privileges to open the {what}: {error}")
    } else {
        anyhow::Error::new(error).context(format!("failed to open the FCP {what}"))
    }
}

pub(crate) fn open_wire(address: SocketAddr) -> Result<WireImpl> {
    let ipv6 = address.is_ipv6();
    let port = address.port();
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
        Type::RAW,
        Some(Protocol::from(i32::from(ethernet_protocol.to_be()))),
    )
    .map_err(|error| privilege_context(error, "packet capture socket"))?;

    #[cfg(target_os = "linux")]
    {
        const LD_HALF: u16 = (libc::BPF_LD | libc::BPF_H | libc::BPF_ABS) as u16;
        const JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        const RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
        let (protocol_offset, source_port_offset, destination_port_offset) =
            if ipv6 { (20, 54, 56) } else { (23, 34, 36) };
        let program = [
            SockFilter::new(LD_HALF, 0, 0, 12),
            SockFilter::new(JEQ_K, 0, 7, u32::from(ethernet_protocol)),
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

    Ok(WireImpl {
        send_socket,
        capture_socket,
        stopped: AtomicBool::new(false),
        port,
        ipv6,
    })
}

impl Wire for WireImpl {
    fn send_packet(&self, packet: &[u8], dst: SocketAddr) -> io::Result<()> {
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
        let send_to = match dst {
            SocketAddr::V6(mut address) => {
                address.set_port(libc::IPPROTO_TCP as u16);
                SocketAddr::V6(address)
            }
            SocketAddr::V4(_) => dst,
        };
        self.send_socket.send_to(packet, &SockAddr::from(send_to))?;
        Ok(())
    }

    #[allow(clippy::indexing_slicing)]
    fn recv_segment(&self) -> Option<Segment> {
        let mut buffer = vec![0; UDP_BUFFER];
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                return None;
            }
            let mut poll_fd = [PollFd::new(&self.capture_socket, PollFlags::IN)];
            let poll_timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            match rustix::event::poll(&mut poll_fd, Some(&poll_timeout)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(_) => {
                    std::thread::sleep(SEND_RETRY_DELAY);
                    continue;
                }
            }
            let (received, _, _) =
                match recvfrom(&self.capture_socket, &mut buffer, RecvFlags::empty()) {
                    Ok(received) => received,
                    Err(error) if matches!(error.raw_os_error(), libc::EAGAIN | libc::EINTR) => {
                        continue;
                    }
                    Err(_) => {
                        std::thread::sleep(SEND_RETRY_DELAY);
                        continue;
                    }
                };
            let Some(segment) = fake_tcp::parse_ethernet(&buffer[..received]) else {
                continue;
            };
            if segment.src.port() != self.port && segment.dst.port() != self.port {
                continue;
            }
            return Some(segment);
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}
