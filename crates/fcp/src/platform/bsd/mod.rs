use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::CString,
    io,
    mem::{size_of, take},
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

use crate::TransportError;
use etherparse::{Ipv6Header, SlicedPacket};
use parking_lot::Mutex;
use pcap::{Active, Capture, Device, Direction, Linktype};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tracing::{trace, warn};

use crate::{
    rawtcp::fake_tcp::{self, Segment},
    utils::RETRY_DELAY,
};

type CaptureSocket = (Capture<Active>, Linktype, u32);

pub(crate) struct Wire {
    send_sockets: Mutex<HashMap<(IpAddr, u32), Socket>>,
    captures: Mutex<Vec<CaptureSocket>>,
    stopped: AtomicBool,
    port: u16,
}

fn parse_ip(packet: &[u8], scope_id: u32) -> Option<Segment> {
    SlicedPacket::from_ip(packet).ok().and_then(|sliced| {
        fake_tcp::segment_from_sliced(&sliced, scope_id, bytes::Bytes::copy_from_slice)
    })
}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(local: SocketAddr, remote: SocketAddr) -> Result<Self, TransportError> {
        let address = SocketAddr::new(local.ip(), remote.port());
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
                        interface.addr.is_ipv4() == address.is_ipv4()
                            && (address.ip().is_unspecified() || interface.addr == address.ip())
                    }))
            {
                continue;
            }
            let name = device.name.clone();
            let scope = CString::new(name.as_str())
                .map_or(0, |scope| unsafe { libc::if_nametoindex(scope.as_ptr()) });
            let opened = (|| -> Result<CaptureSocket, TransportError> {
                let mut capture = Capture::from_device(device)
                    .map_err(|error| {
                        TransportError::Setup(
                            format!("failed to create FCP capture for {name}"),
                            Box::new(error),
                        )
                    })?
                    .promisc(false)
                    .immediate_mode(true)
                    .open()
                    .map_err(|error| {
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
                capture
                    .filter(&format!("tcp port {}", address.port()), true)
                    .map_err(|error| {
                        TransportError::Setup(
                            format!("failed to set FCP capture filter on {name}"),
                            Box::new(error),
                        )
                    })?;
                drop(capture.direction(Direction::In));
                Ok((
                    capture.setnonblock().map_err(|error| {
                        TransportError::Setup(
                            format!("failed to set nonblocking capture on {name}"),
                            Box::new(error),
                        )
                    })?,
                    linktype,
                    scope,
                ))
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
                "no capture interface matches the FCP local address {address}"
            )));
        }
        for error in &errors {
            warn!("FCP capture unavailable, continuing with partial coverage: {error}");
        }
        Ok(Self {
            send_sockets: Mutex::new(HashMap::new()),
            captures: Mutex::new(captures),
            stopped: AtomicBool::new(false),
            port: address.port(),
        })
    }

    pub(crate) fn send_packet(
        &self,
        packet: &[u8],
        payload: &[u8],
        src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<()> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FCP wire stopped",
            ));
        }
        let source = src.ip();
        if source.is_ipv4() != dst.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FCP packet and destination address families do not match",
            ));
        }
        #[cfg(any(
            target_os = "ios",
            target_os = "macos",
            all(target_os = "netbsd", target_endian = "little")
        ))]
        let adjusted = if source.is_ipv4() {
            let mut packet =
                arrayvec::ArrayVec::<u8, 68>::try_from(packet).map_err(io::Error::other)?;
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
        let scope = match dst {
            SocketAddr::V6(address) => address.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        let mut bind = SocketAddr::new(source, 0);
        if let SocketAddr::V6(address) = &mut bind {
            address.set_scope_id(scope);
        }
        let sent = {
            let mut sockets = self.send_sockets.lock();
            let socket = match sockets.entry((source, scope)) {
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
                    entry.insert(opened.map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("failed to open FCP raw send socket: {error}"),
                        )
                    })?)
                }
            };
            let destination = match dst {
                SocketAddr::V4(mut address) => {
                    address.set_port(0);
                    SocketAddr::V4(address)
                }
                SocketAddr::V6(mut address) => {
                    address.set_port(0);
                    SocketAddr::V6(address)
                }
            };
            let result = socket.send_to_vectored(
                &[io::IoSlice::new(bytes), io::IoSlice::new(payload)],
                &SockAddr::from(destination),
            );
            drop(sockets);
            result?
        };
        if sent != bytes.len() + payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial FCP raw packet send",
            ));
        }
        Ok(())
    }

    pub(crate) fn capture(&self, mut deliver: impl FnMut(Segment) -> bool) {
        let mut captures = take(&mut *self.captures.lock());
        let count = captures.len();
        let mut start = 0;
        while !self.stopped.load(Ordering::Relaxed) {
            let found = (0..count).find_map(|offset| {
                let index = (start + offset) % count;
                let (capture, linktype, scope) = captures.get_mut(index)?;
                let segment = match capture.next_packet() {
                    Ok(packet) => match *linktype {
                        Linktype::ETHERNET => SlicedPacket::from_ethernet(packet.data)
                            .ok()
                            .and_then(|sliced| {
                                fake_tcp::segment_from_sliced(
                                    &sliced,
                                    *scope,
                                    bytes::Bytes::copy_from_slice,
                                )
                            }),
                        Linktype::RAW | Linktype::IPV4 | Linktype::IPV6 => {
                            parse_ip(packet.data, *scope)
                        }
                        Linktype::NULL | Linktype::LOOP => packet
                            .data
                            .get(size_of::<u32>()..)
                            .and_then(|data| parse_ip(data, *scope)),
                        _ => None,
                    }
                    .filter(|segment| {
                        segment.src.port() == self.port || segment.dst.port() == self.port
                    }),
                    Err(pcap::Error::NoMorePackets) => None,
                    Err(error) => {
                        trace!(%error, "FCP capture read failed");
                        None
                    }
                };
                segment.map(|segment| (index, segment))
            });
            match found {
                Some((index, segment)) => {
                    start = (index + 1) % count;
                    if !deliver(segment) {
                        return;
                    }
                }
                None => thread::sleep(RETRY_DELAY),
            }
        }
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}
