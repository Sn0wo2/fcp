#![allow(clippy::single_call_fn)]

use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::atomic::Ordering,
};

use etherparse::{
    IpNumber, Ipv4Header, Ipv6Header, NetSlice, SlicedPacket, TcpHeader, TransportSlice,
};

pub(crate) const SYN: u8 = 2;
pub(crate) const PSH: u8 = 8;
pub(crate) const ACK: u8 = 16;
pub(crate) const MARKER: [u8; 4] = [253, 4, b'F', b'C'];
const IP_TTL: u8 = 64;

pub(crate) const TCP_LEN: usize = TcpHeader::MIN_LEN + MARKER.len();
pub(crate) type Headers = arrayvec::ArrayVec<u8, { Ipv6Header::LEN + TCP_LEN }>;

pub(crate) struct Segment {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    pub(crate) payload: bytes::Bytes,
}

impl Segment {
    pub(crate) fn next_ack(&self, mut current: u32) -> u32 {
        advance_rcv(
            &mut current,
            self.seq,
            self.payload.len() + usize::from(self.flags & SYN != 0),
        );
        current
    }
}

pub(crate) fn build_headers(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
) -> io::Result<Headers> {
    let ip_len = if src.is_ipv4() {
        Ipv4Header::MIN_LEN
    } else {
        Ipv6Header::LEN
    };
    let payload_budget =
        usize::from(crate::config::PATH_MTU.load(Ordering::Relaxed)) - ip_len - TCP_LEN;
    if payload.len() > payload_budget {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FCP segment payload exceeds the path MTU budget",
        ));
    }
    let mut tcp = TcpHeader::new(src.port(), dst.port(), seq, u16::MAX);
    tcp.acknowledgment_number = ack_num;
    tcp.syn = flags & SYN != 0;
    tcp.psh = flags & PSH != 0;
    tcp.ack = flags & ACK != 0;
    tcp.set_options_raw(&MARKER).map_err(io::Error::other)?;
    let mut headers = Headers::new();
    let len = (tcp.header_len() + payload.len()) as u16;
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let ip = Ipv4Header::new(
                len,
                IP_TTL,
                IpNumber::TCP,
                source.octets(),
                destination.octets(),
            )
            .map_err(io::Error::other)?;
            tcp.checksum = tcp
                .calc_checksum_ipv4(&ip, payload)
                .map_err(io::Error::other)?;
            ip.write(&mut headers)?;
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let ip = Ipv6Header {
                payload_length: len,
                next_header: IpNumber::TCP,
                hop_limit: IP_TTL,
                source: source.octets(),
                destination: destination.octets(),
                ..Ipv6Header::default()
            };
            tcp.checksum = tcp
                .calc_checksum_ipv6(&ip, payload)
                .map_err(io::Error::other)?;
            ip.write(&mut headers)?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FCP source and destination address families must match",
            ));
        }
    }
    tcp.write(&mut headers)?;
    Ok(headers)
}

pub(crate) fn segment_from_sliced(
    sliced: &SlicedPacket<'_>,
    scope_id: u32,
    payload: impl FnOnce(&[u8]) -> bytes::Bytes,
) -> Option<Segment> {
    let Some(TransportSlice::Tcp(tcp)) = sliced.transport.as_ref() else {
        return None;
    };
    if tcp.options() != MARKER || !tcp.psh() || tcp.rst() || tcp.fin() || tcp.urg() {
        return None;
    }
    let (src, dst, checksum) = match sliced.net.as_ref()? {
        NetSlice::Ipv4(ip) => {
            let ip = ip.header();
            (
                IpAddr::V4(ip.source_addr()),
                IpAddr::V4(ip.destination_addr()),
                tcp.calc_checksum_ipv4(ip.source(), ip.destination()).ok()?,
            )
        }
        NetSlice::Ipv6(ip) => {
            let ip = ip.header();
            (
                IpAddr::V6(ip.source_addr()),
                IpAddr::V6(ip.destination_addr()),
                tcp.calc_checksum_ipv6(ip.source(), ip.destination()).ok()?,
            )
        }
        NetSlice::Arp(_) => return None,
    };
    if checksum != tcp.checksum() {
        crate::INVALID_DATAGRAMS.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let flags = PSH | if tcp.syn() { SYN } else { 0 } | if tcp.ack() { ACK } else { 0 };
    let endpoint = |ip: IpAddr, port: u16| match ip {
        IpAddr::V4(ip) => SocketAddr::from((ip, port)),
        IpAddr::V6(ip) if ip.is_unicast_link_local() => {
            SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id))
        }
        IpAddr::V6(ip) => SocketAddr::from((ip, port)),
    };
    Some(Segment {
        src: endpoint(src, tcp.source_port()),
        dst: endpoint(dst, tcp.destination_port()),
        seq: tcp.sequence_number(),
        ack: tcp.acknowledgment_number(),
        flags,
        payload: payload(tcp.payload()),
    })
}

pub(crate) fn same_endpoint(a: SocketAddr, b: SocketAddr) -> bool {
    match (a, b) {
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            (a.ip(), a.port()) == (b.ip(), b.port())
                && (a.scope_id() == b.scope_id() || a.scope_id() == 0 || b.scope_id() == 0)
        }
        _ => a == b,
    }
}

const fn advance_rcv(rcv_nxt: &mut u32, seq: u32, payload_len: usize) {
    if payload_len == 0 {
        return;
    }
    let end = seq.wrapping_add(payload_len as u32);
    if (((*rcv_nxt).wrapping_sub(end)) as i32) < 0 {
        *rcv_nxt = end;
    }
}

pub(crate) struct Session {
    pub(crate) seq: u32,
    pub(crate) ack: Option<u32>,
    pub(crate) first: bool,
}

impl Session {
    pub(crate) fn observe(&mut self, segment: &Segment) {
        self.ack = Some(segment.next_ack(self.ack.unwrap_or(segment.seq)));
    }
}

#[cfg(test)]
mod test;
