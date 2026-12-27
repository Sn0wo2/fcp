use std::{io, net::SocketAddr, sync::Arc};

use crate::{TransportError, config::Network};
use etherparse::{Ipv6Header, SlicedPacket, TcpHeader};
use socket2::{Domain, Protocol, SockAddr, SockFilter, Socket, Type};
use tokio::io::{Interest, unix::AsyncFd};

use crate::{
    rawtcp::fake_tcp::{self, Segment},
    utils::RECV_BUFFER,
};

pub(crate) struct Wire {
    send_socket: AsyncFd<Socket>,
}

pub(crate) struct Capture {
    socket: AsyncFd<Socket>,
    buffer: bytes::BytesMut,
    port: u16,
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
    pub(crate) fn open(
        local: SocketAddr,
        remote: SocketAddr,
        network: Network,
    ) -> Result<(Arc<Self>, Capture), TransportError> {
        let ipv6 = local.is_ipv6();
        let port = local.port();
        let send_socket = Socket::new(
            Domain::for_address(local),
            Type::RAW,
            Some(Protocol::from(libc::IPPROTO_RAW)),
        )
        .map_err(|error| privilege_context(error, "raw send socket"))?;
        send_socket.set_nonblocking(true)?;
        if let Some(size) = network.send_buffer {
            send_socket.set_send_buffer_size(size.get() as usize)?;
        }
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
        if let Some(size) = network.recv_buffer {
            capture_socket.set_recv_buffer_size(size.get() as usize)?;
        }
        capture_socket.set_nonblocking(true).map_err(|error| {
            TransportError::Setup(
                "failed to enable nonblocking FCP capture".into(),
                Box::new(error),
            )
        })?;

        const IPV6_EXTENSIONS: [u32; 5] = [0, 43, 44, 51, 60];
        const TCP: u32 = libc::IPPROTO_TCP as u32;
        const MARKER: u32 = u32::from_be_bytes(fake_tcp::MARKER);
        const MARKER_OFFSET: u32 = TcpHeader::MIN_LEN as u32;
        const IP6_LEN: u32 = Ipv6Header::LEN as u32;
        let ports = if local == remote {
            u32::from(port)
        } else {
            (u32::from(remote.port()) << 16) | u32::from(port)
        };
        #[cfg(target_os = "android")]
        let ebpf = false;
        #[cfg(target_os = "linux")]
        let ebpf = crate::config::SOCKET_EBPF.load(std::sync::atomic::Ordering::Relaxed)
            || std::env::var_os("FCP_EBPF").is_some_and(|value| value == "1");
        #[cfg(target_os = "linux")]
        if ebpf {
            use std::{
                os::fd::{AsRawFd, FromRawFd, OwnedFd},
                ptr,
            };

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
            let mut filter = Vec::with_capacity(32);
            filter.push(insn(0xbf, 6, 1, 0, 0));
            filter.push(insn(0x30, 0, 0, 0, if ipv6 { 6 } else { 9 }));
            if ipv6 {
                for next in IPV6_EXTENSIONS {
                    filter.push(insn(0x15, 0, 0, 0, next));
                }
            }
            let protocol_check = filter.len();
            filter.push(insn(0x55, 0, 0, 0, TCP));
            if ipv6 {
                filter.push(insn(0x20, 0, 0, 0, IP6_LEN));
            } else {
                filter.push(insn(0x30, 0, 0, 0, 0));
                filter.push(insn(0x54, 0, 0, 0, 15));
                filter.push(insn(0x64, 0, 0, 0, 2));
                filter.push(insn(0xbf, 7, 0, 0, 0));
                filter.push(insn(0x40, 0, 7, 0, 0));
            }
            if local == remote {
                filter.push(insn(0x54, 0, 0, 0, 0xffff));
            }
            filter.push(insn(0x56, 0, 0, 4, ports));
            if ipv6 {
                filter.push(insn(0x20, 0, 0, 0, IP6_LEN + MARKER_OFFSET));
            } else {
                filter.push(insn(0x40, 0, 7, 0, MARKER_OFFSET));
            }
            filter.push(insn(0x56, 0, 0, 2, MARKER));
            filter.push(insn(0xb4, 0, 0, 0, u32::MAX));
            filter.push(insn(0x95, 0, 0, 0, 0));
            let reject = filter.len();
            filter.push(insn(0xb4, 0, 0, 0, 0));
            filter.push(insn(0x95, 0, 0, 0, 0));
            for (index, branch) in filter
                .iter_mut()
                .enumerate()
                .skip(2)
                .take(protocol_check - 1)
            {
                let target = if index == protocol_check {
                    reject
                } else {
                    reject + 2
                };
                branch.offset = (target - index - 1) as i16;
            }
            if ipv6 {
                filter.push(insn(0x30, 0, 0, 0, IP6_LEN));
                for (index, next) in IPV6_EXTENSIONS.into_iter().chain([TCP]).enumerate() {
                    filter.push(insn(
                        0x15,
                        0,
                        0,
                        (IPV6_EXTENSIONS.len() + 2 - index) as i16,
                        next,
                    ));
                }
                filter.extend([
                    insn(0xb4, 0, 0, 0, 0),
                    insn(0x95, 0, 0, 0, 0),
                    insn(0xb4, 0, 0, 0, u32::MAX),
                    insn(0x95, 0, 0, 0, 0),
                ]);
            }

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
            #[cfg(target_pointer_width = "64")]
            let fd = fd as i32;
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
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
        }
        if !ebpf {
            const JEQ: u16 = 0x15;
            const RET: u16 = 0x06;
            const LD_BYTE: u16 = 0x30;
            const LDX_IMM: u16 = 0x01;
            const LDX_IHL: u16 = 0xb1;
            const LD_HALF_IND: u16 = 0x48;
            const LD_WORD_IND: u16 = 0x40;
            let mut program = Vec::with_capacity(24);
            program.push(SockFilter::new(LD_BYTE, 0, 0, if ipv6 { 6 } else { 9 }));
            if ipv6 {
                for (index, next) in IPV6_EXTENSIONS.into_iter().enumerate() {
                    program.push(SockFilter::new(
                        JEQ,
                        (IPV6_EXTENSIONS.len() + 7 - index) as u8,
                        0,
                        next,
                    ));
                }
            }
            program.extend([
                SockFilter::new(JEQ, 0, 6, TCP),
                if ipv6 {
                    SockFilter::new(LDX_IMM, 0, 0, IP6_LEN)
                } else {
                    SockFilter::new(LDX_IHL, 0, 0, 0)
                },
                if local == remote {
                    SockFilter::new(LD_HALF_IND, 0, 0, 2)
                } else {
                    SockFilter::new(LD_WORD_IND, 0, 0, 0)
                },
                SockFilter::new(JEQ, 0, 3, ports),
                SockFilter::new(LD_WORD_IND, 0, 0, MARKER_OFFSET),
                SockFilter::new(JEQ, 0, 1, MARKER),
                SockFilter::new(RET, 0, 0, u32::MAX),
                SockFilter::new(RET, 0, 0, 0),
            ]);
            if ipv6 {
                program.push(SockFilter::new(LD_BYTE, 0, 0, IP6_LEN));
                for (index, next) in IPV6_EXTENSIONS.into_iter().chain([TCP]).enumerate() {
                    program.push(SockFilter::new(
                        JEQ,
                        (IPV6_EXTENSIONS.len() + 1 - index) as u8,
                        0,
                        next,
                    ));
                }
                program.push(SockFilter::new(RET, 0, 0, 0));
                program.push(SockFilter::new(RET, 0, 0, u32::MAX));
            }
            capture_socket.attach_filter(&program).map_err(|error| {
                TransportError::Setup(
                    "failed to attach the FCP BPF filter".into(),
                    Box::new(error),
                )
            })?;
        }

        Ok((
            Arc::new(Self {
                send_socket: unsafe {
                    AsyncFd::register_with_interest(send_socket, Interest::WRITABLE)
                }
                .map_err(io::Error::from)?,
            }),
            Capture {
                socket: unsafe {
                    AsyncFd::register_with_interest(capture_socket, Interest::READABLE)
                }
                .map_err(io::Error::from)?,
                buffer: bytes::BytesMut::with_capacity(RECV_BUFFER * 2),
                port,
            },
        ))
    }

    pub(crate) async fn send_packet(
        &self,
        packet: &[u8],
        payload: &[u8],
        _src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<()> {
        let mut destination = dst;
        destination.set_port(0);
        let destination = SockAddr::from(destination);
        let slices = [io::IoSlice::new(packet), io::IoSlice::new(payload)];
        let sent = self
            .send_socket
            .async_io(Interest::WRITABLE, |socket| {
                socket.send_to_vectored(&slices, &destination)
            })
            .await?;
        if sent != packet.len() + payload.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

impl Capture {
    pub(crate) async fn recv(&mut self) -> Option<Segment> {
        let buffer = &mut self.buffer;
        loop {
            if !buffer.try_reclaim(RECV_BUFFER) {
                *buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
            }
            let received = self
                .socket
                .async_io(Interest::READABLE, |socket| {
                    socket.recv_from(buffer.spare_capacity_mut())
                })
                .await;
            let (size, source) = match received {
                Ok(packet) => packet,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    tracing::warn!(%error, "FCP capture failed");
                    return None;
                }
            };
            if source.family() != libc::AF_PACKET as socket2::sa_family_t {
                continue;
            }
            let source = unsafe { &*source.as_ptr().cast::<libc::sockaddr_ll>() };
            const PACKET_OUTGOING: u8 = 4;
            if source.sll_pkttype == PACKET_OUTGOING {
                continue;
            }
            unsafe { buffer.set_len(size) };
            let packet = buffer.split_to(size).freeze();
            let scope = u32::try_from(source.sll_ifindex).unwrap_or(0);
            if let Ok(sliced) = SlicedPacket::from_ip(&packet)
                && let Some(segment) =
                    fake_tcp::segment_from_sliced(&sliced, scope, |data| packet.slice_ref(data))
                && segment.dst.port() == self.port
            {
                return Some(segment);
            }
        }
    }
}
