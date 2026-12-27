use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::CString,
    io,
    net::SocketAddr,
    sync::Arc,
    task::Poll,
};

use crate::{TransportError, config::Network};
use etherparse::{Ipv6Header, SlicedPacket};
use parking_lot::Mutex;
use pcap::{Active, Device, Direction, Linktype};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{Interest, unix::AsyncFd};
use tracing::warn;

use crate::rawtcp::fake_tcp::{self, Segment};

type CaptureSocket = (AsyncFd<pcap::Capture<Active>>, Linktype, u32);

pub(crate) struct Wire {
    send_sockets: Mutex<HashMap<SocketAddr, Arc<AsyncFd<Socket>>>>,
    network: Network,
}

pub(crate) struct Capture {
    devices: Vec<CaptureSocket>,
    cursor: usize,
}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(
        local: SocketAddr,
        remote: SocketAddr,
        network: Network,
    ) -> Result<(Arc<Self>, Capture), TransportError> {
        let mut filter = format!(
            "{} and tcp dst port {}",
            if local.is_ipv6() { "ip6" } else { "ip" },
            local.port()
        );
        if remote != local {
            filter.push_str(&format!(" and tcp src port {}", remote.port()));
        }
        let mut captures = Vec::new();
        let mut errors = Vec::new();
        for device in Device::list().map_err(|error| {
            TransportError::Setup(
                "failed to enumerate capture interfaces".into(),
                Box::new(error),
            )
        })? {
            if !device.flags.is_up()
                || (!device.flags.is_loopback()
                    && !device.addresses.iter().any(|interface| {
                        interface.addr.is_ipv4() == local.is_ipv4()
                            && (local.ip().is_unspecified() || interface.addr == local.ip())
                    }))
            {
                continue;
            }
            let name = device.name.clone();
            let scope = CString::new(name.as_str())
                .map_or(0, |scope| unsafe { libc::if_nametoindex(scope.as_ptr()) });
            let opened = (|| -> Result<CaptureSocket, TransportError> {
                let capture = pcap::Capture::from_device(device)
                    .map_err(|error| {
                        TransportError::Setup(
                            format!("failed to create FCP capture for {name}"),
                            Box::new(error),
                        )
                    })?
                    .promisc(false)
                    .immediate_mode(true);
                let capture = if let Some(size) = network.recv_buffer {
                    capture.buffer_size(i32::try_from(size.get()).unwrap_or(i32::MAX))
                } else {
                    capture
                };
                let mut capture = capture.open().map_err(|error| {
                    TransportError::Setup(
                        format!("failed to open FCP capture for {name}"),
                        Box::new(error),
                    )
                })?;
                let mut linktype = capture.get_datalink();
                if !matches!(
                    linktype,
                    Linktype::ETHERNET
                        | Linktype::RAW
                        | Linktype::IPV4
                        | Linktype::IPV6
                        | Linktype::NULL
                        | Linktype::LOOP
                ) {
                    let datalinks = capture.list_datalinks().map_err(|error| {
                        TransportError::Setup(
                            format!("failed to query capture formats for {name}"),
                            Box::new(error),
                        )
                    })?;
                    let Some(ethernet) = datalinks
                        .into_iter()
                        .find(|linktype| *linktype == Linktype::ETHERNET)
                    else {
                        return Err(TransportError::Platform(format!(
                            "FCP cannot parse the capture format on interface {name}"
                        )));
                    };
                    capture.set_datalink(ethernet).map_err(|error| {
                        TransportError::Setup(
                            format!("failed to select Ethernet capture on {name}"),
                            Box::new(error),
                        )
                    })?;
                    linktype = ethernet;
                }
                capture.filter(&filter, true).map_err(|error| {
                    TransportError::Setup(
                        format!("failed to set FCP capture filter on {name}"),
                        Box::new(error),
                    )
                })?;
                if let Err(error) = capture.direction(Direction::In) {
                    warn!(%error, %name, "FCP inbound-only capture unavailable");
                }
                let capture = capture.setnonblock().map_err(|error| {
                    TransportError::Setup(
                        format!("failed to set nonblocking capture on {name}"),
                        Box::new(error),
                    )
                })?;
                let fd = unsafe { AsyncFd::register_with_interest(capture, Interest::READABLE) }
                    .map_err(io::Error::from)?;
                Ok((fd, linktype, scope))
            })();
            match opened {
                Ok(capture) => captures.push(capture),
                Err(error) => errors.push(format!("{name}: {error:#}")),
            }
        }
        if captures.is_empty() {
            if !errors.is_empty() {
                return Err(TransportError::Platform(format!(
                    "failed to open any FCP capture interface: {}",
                    errors.join("; ")
                )));
            }
            return Err(TransportError::Platform(format!(
                "no capture interface matches the FCP local address {local}"
            )));
        }
        for error in &errors {
            warn!("FCP capture unavailable, continuing with partial coverage: {error}");
        }
        Ok((
            Arc::new(Self {
                send_sockets: Mutex::new(HashMap::new()),
                network,
            }),
            Capture {
                devices: captures,
                cursor: 0,
            },
        ))
    }

    pub(crate) async fn send_packet(
        &self,
        packet: &[u8],
        payload: &[u8],
        src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<()> {
        let source = src.ip();
        #[cfg(any(
            target_os = "ios",
            target_os = "macos",
            all(target_os = "netbsd", target_endian = "little")
        ))]
        let adjusted = if source.is_ipv4() {
            let mut packet = fake_tcp::Headers::try_from(packet).map_err(io::Error::other)?;
            if let Some(length) = packet.get_mut(2..4) {
                length.reverse();
            }
            if let Some(offset) = packet.get_mut(6..8) {
                offset.reverse();
            }
            Some(packet)
        } else {
            None
        };
        #[cfg(any(
            target_os = "ios",
            target_os = "macos",
            all(target_os = "netbsd", target_endian = "little")
        ))]
        let packet = adjusted.as_deref().unwrap_or(packet);
        let bytes = if source.is_ipv6() {
            packet.get(Ipv6Header::LEN..).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid FCP IPv6 packet")
            })?
        } else {
            packet
        };
        let mut bind = src;
        bind.set_port(0);
        if source.is_ipv4() {
            bind.set_ip(std::net::Ipv4Addr::UNSPECIFIED.into());
        }
        let socket = {
            let mut sockets = self.send_sockets.lock();
            match sockets.entry(bind) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let opened = if source.is_ipv6() {
                        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::TCP))
                            .and_then(|socket| socket.bind(&SockAddr::from(bind)).map(|_| socket))
                    } else {
                        Socket::new(
                            Domain::IPV4,
                            Type::RAW,
                            Some(Protocol::from(libc::IPPROTO_RAW)),
                        )
                        .and_then(|socket| socket.set_header_included_v4(true).map(|_| socket))
                    };
                    let socket = opened.map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("failed to open FCP raw send socket: {error}"),
                        )
                    })?;
                    socket.set_nonblocking(true)?;
                    if let Some(size) = self.network.send_buffer {
                        socket.set_send_buffer_size(size.get() as usize)?;
                    }
                    entry.insert(Arc::new(
                        unsafe { AsyncFd::register_with_interest(socket, Interest::WRITABLE) }
                            .map_err(io::Error::from)?,
                    ))
                }
            }
            .clone()
        };
        let mut destination = dst;
        destination.set_port(0);
        let destination = SockAddr::from(destination);
        let slices = [io::IoSlice::new(bytes), io::IoSlice::new(payload)];
        let sent = socket
            .async_io(Interest::WRITABLE, |socket| {
                socket.send_to_vectored(&slices, &destination)
            })
            .await?;
        if sent != bytes.len() + payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial FCP raw packet send",
            ));
        }
        Ok(())
    }
}

impl Capture {
    pub(crate) async fn recv(&mut self) -> Option<Segment> {
        while !self.devices.is_empty() {
            tokio::task::consume_budget().await;
            let result = std::future::poll_fn(|cx| {
                let count = self.devices.len();
                for _ in 0..count {
                    let index = self.cursor % count;
                    self.cursor = index + 1;
                    let Some((socket, linktype, scope)) = self.devices.get_mut(index) else {
                        continue;
                    };
                    let mut ready = match socket.poll_read_ready_mut(cx) {
                        Poll::Pending => continue,
                        Poll::Ready(Ok(guard)) => guard,
                        Poll::Ready(Err(error)) => {
                            warn!(%error, "FCP capture descriptor failed");
                            return Poll::Ready(Err(index));
                        }
                    };
                    let packet = match ready.get_inner_mut().next_packet() {
                        Ok(packet) => packet,
                        Err(pcap::Error::TimeoutExpired) => {
                            ready.clear_ready();
                            return Poll::Ready(Ok(None));
                        }
                        Err(error) => {
                            warn!(%error, "FCP capture read failed");
                            return Poll::Ready(Err(index));
                        }
                    };
                    let sliced = match *linktype {
                        Linktype::ETHERNET => SlicedPacket::from_ethernet(packet.data).ok(),
                        Linktype::RAW | Linktype::IPV4 | Linktype::IPV6 => {
                            SlicedPacket::from_ip(packet.data).ok()
                        }
                        Linktype::NULL | Linktype::LOOP => packet
                            .data
                            .get(size_of::<u32>()..)
                            .and_then(|data| SlicedPacket::from_ip(data).ok()),
                        _ => None,
                    };
                    return Poll::Ready(Ok(sliced.and_then(|sliced| {
                        fake_tcp::segment_from_sliced(
                            &sliced,
                            *scope,
                            bytes::Bytes::copy_from_slice,
                        )
                    })));
                }
                Poll::Pending
            })
            .await;
            match result {
                Ok(Some(segment)) => return Some(segment),
                Ok(None) => {}
                Err(index) => {
                    self.devices.swap_remove(index);
                }
            }
        }
        None
    }
}
