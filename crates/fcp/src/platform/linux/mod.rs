use std::{
    ffi::c_void,
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::AsRawFd,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::TransportError;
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
    capture_socket: tokio::io::unix::AsyncFd<Socket>,
    stopped: AtomicBool,
    port: u16,
    ipv6: bool,
}

fn privilege_context(error: io::Error, what: &'static str) -> TransportError {
    if error.kind() == io::ErrorKind::PermissionDenied {
        TransportError::Setup(
            format!("FCP requires root/CAP_NET_RAW privileges to open the {what}"),
            Box::new(error),
        )
    } else {
        TransportError::Setup(format!("failed to open the FCP {what}"), Box::new(error))
    }
}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(local: SocketAddr, _remote: SocketAddr) -> Result<Self, TransportError> {
        let ipv6 = local.is_ipv6();
        let port = local.port();
        let send_socket = Socket::new(
            if ipv6 { Domain::IPV6 } else { Domain::IPV4 },
            Type::RAW,
            Some(Protocol::from(libc::IPPROTO_RAW)),
        )
        .map_err(|error| privilege_context(error, "raw send socket"))?;
        if ipv6 {
            send_socket.set_header_included_v6(true).map_err(|error| {
                TransportError::Setup("failed to set IPV6_HDRINCL".into(), Box::new(error))
            })?;
        } else {
            send_socket.set_header_included_v4(true).map_err(|error| {
                TransportError::Setup("failed to set IP_HDRINCL".into(), Box::new(error))
            })?;
        }

        let ethernet_protocol = u16::try_from(if ipv6 {
            libc::ETH_P_IPV6
        } else {
            libc::ETH_P_IP
        })
        .map_err(|error| {
            TransportError::Setup("invalid Ethernet protocol".into(), Box::new(error))
        })?;
        let capture_socket = Socket::new(
            Domain::from(libc::AF_PACKET),
            Type::DGRAM,
            Some(Protocol::from(i32::from(ethernet_protocol.to_be()))),
        )
        .map_err(|error| privilege_context(error, "packet capture socket"))?;
        capture_socket.set_nonblocking(true).map_err(|error| {
            TransportError::Setup(
                "failed to enable nonblocking FCP capture".into(),
                Box::new(error),
            )
        })?;

        #[cfg(target_os = "linux")]
        if crate::config::SOCKET_EBPF.load(Ordering::Relaxed)
            || std::env::var_os("FCP_EBPF").is_some_and(|value| value == "1")
        {
            use std::os::fd::{FromRawFd, OwnedFd};

            #[repr(C)]
            struct Insn {
                opcode: u8,
                registers: u8,
                offset: i16,
                immediate: u32,
            }
            #[repr(C)]
            struct Program {
                kind: u32,
                count: u32,
                instructions: u64,
                license: u64,
                log_level: u32,
                log_size: u32,
                log_buffer: u64,
                kernel_version: u32,
                flags: u32,
            }

            let insn = |opcode, dst: u8, src: u8, offset, immediate| Insn {
                opcode,
                registers: if cfg!(target_endian = "little") {
                    dst | (src << 4)
                } else {
                    (dst << 4) | src
                },
                offset,
                immediate,
            };
            let listener = local == _remote;
            let mut filter = Vec::with_capacity(20);
            filter.push(insn(0xbf, 6, 1, 0, 0));
            filter.push(insn(0x30, 0, 0, 0, if ipv6 { 6 } else { 9 }));
            if ipv6 {
                for next in [0, 43, 44, 51, 60] {
                    filter.push(insn(0x15, 0, 0, 0, next));
                }
            }
            let protocol_check = filter.len();
            filter.push(insn(0x55, 0, 0, 0, libc::IPPROTO_TCP as u32));
            if ipv6 {
                filter.push(insn(0x20, 0, 0, 0, 40));
            } else {
                filter.push(insn(0x30, 0, 0, 0, 0));
                filter.push(insn(0x54, 0, 0, 0, 15));
                filter.push(insn(0x64, 0, 0, 0, 2));
                filter.push(insn(0xbf, 7, 0, 0, 0));
                filter.push(insn(0x40, 0, 7, 0, 0));
            }
            let ports = if listener {
                filter.push(insn(0x54, 0, 0, 0, 0xffff));
                u32::from(port)
            } else {
                (u32::from(_remote.port()) << 16) | u32::from(port)
            };
            filter.push(insn(0x56, 0, 0, 2, ports));
            filter.push(insn(0xb4, 0, 0, 0, u32::MAX));
            filter.push(insn(0x95, 0, 0, 0, 0));
            let accept = filter.len() - 2;
            for (index, branch) in filter
                .iter_mut()
                .enumerate()
                .skip(2)
                .take(protocol_check - 1)
            {
                let target = if index == protocol_check {
                    accept + 2
                } else {
                    accept
                };
                branch.offset = (target - index - 1) as i16;
            }
            filter.push(insn(0xb4, 0, 0, 0, 0));
            filter.push(insn(0x95, 0, 0, 0, 0));

            let program = Program {
                kind: 1,
                count: u32::try_from(filter.len()).map_err(|error| {
                    TransportError::Setup("invalid filter length".into(), Box::new(error))
                })?,
                instructions: filter.as_ptr() as u64,
                license: c"GPL".as_ptr() as u64,
                log_level: 0,
                log_size: 0,
                log_buffer: 0,
                kernel_version: 0,
                flags: 0,
            };
            let fd = unsafe {
                libc::syscall(libc::SYS_bpf, 5, &raw const program, size_of::<Program>())
            };
            if fd < 0 {
                return Err(io::Error::last_os_error())
                    .map_err(|error| TransportError::Setup("failed to load FCP socket eBPF; omit --ebpf and unset FCP_EBPF to use classic BPF".into(),Box::new(error)));
            }
            let fd = unsafe {
                OwnedFd::from_raw_fd(i32::try_from(fd).map_err(|error| {
                    TransportError::Setup("invalid filter parameter".into(), Box::new(error))
                })?)
            };
            let raw = fd.as_raw_fd();
            if unsafe {
                libc::setsockopt(
                    capture_socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ATTACH_BPF,
                    ptr::from_ref(&raw).cast(),
                    size_of::<i32>() as libc::socklen_t,
                )
            } != 0
            {
                return Err(io::Error::last_os_error()).map_err(|error| {
                    TransportError::Setup(
                        "failed to attach FCP socket eBPF".into(),
                        Box::new(error),
                    )
                });
            }
        } else {
            const JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
            const RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
            const PORT: u16 = (libc::BPF_LD | libc::BPF_H | libc::BPF_IND) as u16;
            let mut program = Vec::with_capacity(14);
            program.push(SockFilter::new(
                (libc::BPF_LD | libc::BPF_B | libc::BPF_ABS) as u16,
                0,
                0,
                if ipv6 { 6 } else { 9 },
            ));
            if ipv6 {
                for (next, jump) in [(0, 10), (43, 9), (44, 8), (51, 7), (60, 6)] {
                    program.push(SockFilter::new(JEQ_K, jump, 0, next));
                }
            }
            program.extend([
                SockFilter::new(JEQ_K, 0, 6, libc::IPPROTO_TCP as u32),
                if ipv6 {
                    SockFilter::new((libc::BPF_LDX | libc::BPF_IMM) as u16, 0, 0, 40)
                } else {
                    SockFilter::new(
                        (libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH) as u16,
                        0,
                        0,
                        0,
                    )
                },
                SockFilter::new(PORT, 0, 0, 0),
                SockFilter::new(JEQ_K, 2, 0, u32::from(port)),
                SockFilter::new(PORT, 0, 0, 2),
                SockFilter::new(JEQ_K, 0, 1, u32::from(port)),
                SockFilter::new(RET_K, 0, 0, 262_144),
                SockFilter::new(RET_K, 0, 0, 0),
            ]);
            capture_socket.attach_filter(&program).map_err(|error| {
                TransportError::Setup(
                    "failed to attach the FCP BPF filter".into(),
                    Box::new(error),
                )
            })?;
        }

        Ok(Self {
            send_socket,
            capture_socket: unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    capture_socket,
                    tokio::io::Interest::READABLE,
                )
            }
            .map_err(io::Error::from)?,
            stopped: AtomicBool::new(false),
            port,
            ipv6,
        })
    }

    pub(crate) fn send_packet(
        &self,
        packet: &[u8],
        payload: &[u8],
        _src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<()> {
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
        self.send_socket.send_to_vectored(
            &[io::IoSlice::new(packet), io::IoSlice::new(payload)],
            &SockAddr::from(destination),
        )?;
        Ok(())
    }

    pub(crate) async fn recv(&self, buffer: &mut bytes::BytesMut) -> Option<Segment> {
        loop {
            let mut ready = self.capture_socket.readable().await.ok()?;
            if !buffer.try_reclaim(RECV_BUFFER) {
                *buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
            }
            let mut source: libc::sockaddr_ll = unsafe { zeroed() };
            let mut source_len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let received = ready.try_io(|socket| {
                let size = unsafe {
                    libc::recvfrom(
                        socket.get_ref().as_raw_fd(),
                        buffer.spare_capacity_mut().as_mut_ptr().cast::<c_void>(),
                        RECV_BUFFER,
                        0,
                        ptr::from_mut(&mut source).cast::<libc::sockaddr>(),
                        &mut source_len,
                    )
                };
                usize::try_from(size).map_err(|_| io::Error::last_os_error())
            });
            drop(ready);
            let size = match received {
                Ok(Ok(size)) => size,
                Err(_) => continue,
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "FCP capture error");
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
            };
            unsafe {
                buffer.set_len(size);
            }
            let packet = buffer.split_to(size).freeze();
            let scope = u32::try_from(source.sll_ifindex).unwrap_or(0);
            if let Ok(sliced) = SlicedPacket::from_ip(&packet)
                && let Some(segment) =
                    fake_tcp::segment_from_sliced(&sliced, scope, |data| packet.slice_ref(data))
                && (segment.src.port() == self.port || segment.dst.port() == self.port)
            {
                return Some(segment);
            }
        }
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}
