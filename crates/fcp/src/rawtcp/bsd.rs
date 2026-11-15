use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    mem::size_of,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread,
};

use anyhow::{Context as _, Result, bail};
use etherparse::{Ipv6Header, NetSlice, SlicedPacket};
use parking_lot::Mutex;
use pcap::{Active, Capture, Device, Direction, Linktype};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tracing::trace;

use crate::{
    rawtcp::{Segment, Wire, fake_tcp},
    utils::SEND_RETRY_DELAY,
};

type CaptureSocket = (Capture<Active>, Linktype);

pub(crate) struct WireImpl {
    send_sockets: Mutex<HashMap<IpAddr, Socket>>,
    capture_sockets: Mutex<Vec<CaptureSocket>>,
    next_capture: AtomicUsize,
    stopped: AtomicBool,
    port: u16,
}

impl std::fmt::Debug for WireImpl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireImpl")
            .field("capture_sockets", &self.capture_sockets.lock().len())
            .field("port", &self.port)
            .finish()
    }
}

pub(crate) fn open_wire(address: SocketAddr) -> Result<WireImpl> {
    let mut captures = Vec::new();
    let mut errors = Vec::new();
    for device in Device::list().context("failed to enumerate capture interfaces")? {
        if !device.flags.is_up()
            || !device.addresses.iter().any(|interface| {
                interface.addr.is_ipv4() == address.is_ipv4()
                    && (address.ip().is_unspecified() || interface.addr == address.ip())
            })
        {
            continue;
        }
        let name = device.name.clone();
        let opened = (|| -> Result<CaptureSocket> {
            let mut capture = Capture::from_device(device)
                .with_context(|| format!("failed to create FCP capture for {name}"))?
                .promisc(false)
                .immediate_mode(true)
                .open()
                .with_context(|| format!("failed to open FCP capture for {name}"))?;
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
                let datalinks = capture
                    .list_datalinks()
                    .with_context(|| format!("failed to query capture formats for {name}"))?;
                let Some(ethernet) = datalinks
                    .into_iter()
                    .find(|linktype| *linktype == Linktype::ETHERNET)
                else {
                    bail!("FCP cannot parse the capture format on interface {name}");
                };
                capture
                    .set_datalink(ethernet)
                    .with_context(|| format!("failed to select Ethernet capture on {name}"))?;
                linktype = ethernet;
            }
            capture
                .filter(&format!("tcp port {}", address.port()), true)
                .with_context(|| format!("failed to set FCP capture filter on {name}"))?;
            drop(capture.direction(Direction::In));
            Ok((capture.setnonblock()?, linktype))
        })();
        match opened {
            Ok(capture) => captures.push(capture),
            Err(error) => errors.push(format!("{name}: {error:#}")),
        }
    }
    if captures.is_empty() {
        if !errors.is_empty() {
            bail!(
                "failed to open any FCP capture interface: {}",
                errors.join("; ")
            );
        }
        bail!("no capture interface matches the FCP local address {address}");
    }
    Ok(WireImpl {
        send_sockets: Mutex::new(HashMap::new()),
        capture_sockets: Mutex::new(captures),
        next_capture: AtomicUsize::new(0),
        stopped: AtomicBool::new(false),
        port: address.port(),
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
        let source = SlicedPacket::from_ip(packet)
            .ok()
            .and_then(|sliced| match sliced.net.as_ref()? {
                NetSlice::Ipv4(ip) => Some(IpAddr::V4(ip.header().source_addr())),
                NetSlice::Ipv6(ip) => Some(IpAddr::V6(ip.header().source_addr())),
                NetSlice::Arp(_) => None,
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid FCP IP packet"))?;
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
        let packet = if source.is_ipv4() {
            let mut packet = packet.to_vec();
            if let Some(length) = packet.get_mut(2..4) {
                length.reverse();
            }
            if let Some(offset) = packet.get_mut(6..8) {
                offset.reverse();
            }
            Cow::Owned(packet)
        } else {
            Cow::Borrowed(packet)
        };
        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        let packet = Cow::Borrowed(packet);
        let packet = packet.as_ref();
        let bytes = if source.is_ipv6() {
            packet.get(Ipv6Header::LEN..).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid FCP IPv6 packet")
            })?
        } else {
            packet
        };
        let sent = {
            let mut sockets = self.send_sockets.lock();
            let socket = match sockets.entry(source) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let opened = if source.is_ipv6() {
                        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::TCP)).and_then(
                            |socket| {
                                socket
                                    .bind(&SockAddr::from(SocketAddr::new(source, 0)))
                                    .map(|_| socket)
                            },
                        )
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
            let result = socket.send_to(bytes, &SockAddr::from(destination));
            drop(sockets);
            result?
        };
        if sent != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial FCP raw packet send",
            ));
        }
        Ok(())
    }

    fn recv_segment(&self) -> Option<Segment> {
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                return None;
            }
            let segment = {
                let mut captures = self.capture_sockets.lock();
                let count = captures.len();
                let start = self.next_capture.load(Ordering::Relaxed) % count;
                (0..count).find_map(|offset| {
                    let index = (start + offset) % count;
                    let Some((capture, linktype)) = captures.get_mut(index) else {
                        return None;
                    };
                    let segment = match capture.next_packet() {
                        Ok(packet) => match *linktype {
                            Linktype::ETHERNET => fake_tcp::parse_ethernet(packet.data),
                            Linktype::RAW | Linktype::IPV4 | Linktype::IPV6 => {
                                fake_tcp::parse_ip(packet.data)
                            }
                            Linktype::NULL | Linktype::LOOP => packet
                                .data
                                .get(size_of::<u32>()..)
                                .and_then(fake_tcp::parse_ip),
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
                    if segment.is_some() {
                        self.next_capture
                            .store((index + 1) % count, Ordering::Relaxed);
                    }
                    segment
                })
            };
            if segment.is_some() {
                return segment;
            }
            thread::sleep(SEND_RETRY_DELAY);
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}
