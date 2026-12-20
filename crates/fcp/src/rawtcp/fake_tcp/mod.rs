#![allow(clippy::single_call_fn)]

use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{
        LazyLock,
        atomic::{AtomicU16, Ordering},
    },
};

use etherparse::{
    IpNumber, Ipv4Header, Ipv6Header, NetSlice, SlicedPacket, TcpHeader, TransportSlice,
};
use rand::random;

pub(crate) const SYN: u8 = 2;
pub(crate) const PSH: u8 = 8;
pub(crate) const ACK: u8 = 16;
const MARKER: [u8; 4] = [253, 4, b'F', b'C'];
const IP_TTL: u8 = 64;

static IP_ID: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(random()));

pub(crate) struct Segment {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) seq: u32,
    pub(crate) flags: u8,
    pub(crate) payload: bytes::Bytes,
}

pub(crate) fn build_headers(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
) -> io::Result<arrayvec::ArrayVec<u8, 68>> {
    let ip_len = if src.is_ipv4() {
        Ipv4Header::MIN_LEN
    } else {
        Ipv6Header::LEN
    };
    let payload_budget = usize::from(crate::config::PATH_MTU.load(Ordering::Relaxed))
        - ip_len
        - TcpHeader::MIN_LEN
        - MARKER.len();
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
    let mut headers = arrayvec::ArrayVec::new();
    let len = (tcp.header_len() + payload.len()) as u16;
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let mut ip = Ipv4Header::new(
                len,
                IP_TTL,
                IpNumber::TCP,
                source.octets(),
                destination.octets(),
            )
            .map_err(io::Error::other)?;
            ip.identification = IP_ID.fetch_add(1, Ordering::Relaxed);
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
    let (src, dst) = match sliced.net.as_ref()? {
        NetSlice::Ipv4(ip) => (
            IpAddr::V4(ip.header().source_addr()),
            IpAddr::V4(ip.header().destination_addr()),
        ),
        NetSlice::Ipv6(ip) => (
            IpAddr::V6(ip.header().source_addr()),
            IpAddr::V6(ip.header().destination_addr()),
        ),
        NetSlice::Arp(_) => return None,
    };
    let Some(TransportSlice::Tcp(tcp)) = sliced.transport.as_ref() else {
        return None;
    };
    if tcp.options() != MARKER || !tcp.psh() || tcp.rst() || tcp.fin() || tcp.urg() {
        return None;
    }
    let flags = PSH | if tcp.syn() { SYN } else { 0 } | if tcp.ack() { ACK } else { 0 };
    let endpoint = |ip: IpAddr, port: u16| match ip {
        IpAddr::V4(ip) => SocketAddr::from((ip, port)),
        IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)),
    };
    Some(Segment {
        src: endpoint(src, tcp.source_port()),
        dst: endpoint(dst, tcp.destination_port()),
        seq: tcp.sequence_number(),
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
        let seq = segment
            .seq
            .wrapping_add(u32::from(segment.flags & SYN != 0));
        advance_rcv(self.ack.get_or_insert(seq), seq, segment.payload.len());
    }
}

#[cfg(test)]
mod test;
