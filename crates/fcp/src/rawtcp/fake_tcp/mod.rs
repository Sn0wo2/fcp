#![allow(clippy::single_call_fn)]

use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{
        LazyLock,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};

use etherparse::{
    IpHeaders, Ipv4Extensions, Ipv4Header, Ipv6Extensions, Ipv6Header, NetSlice, PacketBuilder,
    SlicedPacket, TcpHeader, TcpOptionElement, TransportSlice,
};
use rand::random;

pub(crate) const FIN: u8 = 0x01;
pub(crate) const SYN: u8 = 0x02;
pub(crate) const RST: u8 = 0x04;
pub(crate) const PSH: u8 = 0x08;
pub(crate) const ACK: u8 = 0x10;

const WINDOW: u16 = u16::MAX;
const WS_SCALE: u8 = 7;

pub(crate) const ACK_THRESHOLD: u32 = 32_768;

const IP_TTL: u8 = 64;
const PATH_MTU: usize = 1500;

static IP_ID: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(random()));

pub(crate) struct Segment {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) seq: u32,
    pub(crate) ack_num: u32,
    pub(crate) flags: u8,
    pub(crate) payload: Vec<u8>,
}

pub(crate) fn build_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let ip = match (src.ip(), dst.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => IpHeaders::Ipv4(
            Ipv4Header {
                identification: IP_ID.fetch_add(1, Ordering::Relaxed),
                time_to_live: IP_TTL,
                source: source.octets(),
                destination: destination.octets(),
                ..Ipv4Header::default()
            },
            Ipv4Extensions::default(),
        ),
        (IpAddr::V6(source), IpAddr::V6(destination)) => IpHeaders::Ipv6(
            Ipv6Header {
                hop_limit: IP_TTL,
                source: source.octets(),
                destination: destination.octets(),
                ..Ipv6Header::default()
            },
            Ipv6Extensions::default(),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FCP source and destination address families must match",
            ));
        }
    };
    let payload_budget = PATH_MTU - ip.header_len() - TcpHeader::MIN_LEN;
    if payload.len() > payload_budget {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FCP segment payload exceeds the path MTU budget",
        ));
    }
    let mut tcp = TcpHeader::new(src.port(), dst.port(), seq, WINDOW);
    tcp.acknowledgment_number = ack_num;
    tcp.fin = flags & FIN != 0;
    tcp.syn = flags & SYN != 0;
    tcp.rst = flags & RST != 0;
    tcp.psh = flags & PSH != 0;
    tcp.ack = flags & ACK != 0;
    if tcp.syn {
        tcp.set_options(&[
            TcpOptionElement::MaximumSegmentSize(payload_budget as u16),
            TcpOptionElement::WindowScale(WS_SCALE),
        ])
        .map_err(io::Error::other)?;
    }
    let builder = PacketBuilder::ip(ip).tcp_header(tcp);
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write_to_vec(&mut packet, payload)
        .map_err(io::Error::other)?;
    Ok(packet)
}

pub(crate) fn segment_from_sliced(sliced: &SlicedPacket<'_>, scope_id: u32) -> Option<Segment> {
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
    let mut flags = 0;
    if tcp.fin() {
        flags |= FIN;
    }
    if tcp.syn() {
        flags |= SYN;
    }
    if tcp.rst() {
        flags |= RST;
    }
    if tcp.psh() {
        flags |= PSH;
    }
    if tcp.ack() {
        flags |= ACK;
    }
    let endpoint = |ip: IpAddr, port: u16| match ip {
        IpAddr::V4(ip) => SocketAddr::from((ip, port)),
        IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)),
    };
    Some(Segment {
        src: endpoint(src, tcp.source_port()),
        dst: endpoint(dst, tcp.destination_port()),
        seq: tcp.sequence_number(),
        ack_num: tcp.acknowledgment_number(),
        flags,
        payload: tcp.payload().to_vec(),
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

pub(crate) fn unknown_reset(segment: &Segment) -> Option<(u32, u32, u8)> {
    if segment.flags & (RST | SYN) != 0 {
        return None;
    }
    if segment.flags & ACK != 0 {
        let fin = u32::from(segment.flags & FIN != 0);
        Some((
            segment.ack_num,
            segment.seq.wrapping_add(segment.payload.len() as u32 + fin),
            RST | ACK,
        ))
    } else {
        Some((0, 0, RST))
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
    pub(crate) snd_isn: u32,
    pub(crate) snd_nxt: u32,
    pub(crate) rcv_nxt: u32,
    pub(crate) unacked: u32,
    pub(crate) last_rx: Instant,
}

impl Session {
    pub(crate) fn new(client_seq: u32) -> Self {
        let snd_isn = random();
        Self {
            snd_isn,
            snd_nxt: snd_isn.wrapping_add(1),
            rcv_nxt: client_seq.wrapping_add(1),
            unacked: 0,
            last_rx: Instant::now(),
        }
    }

    pub(crate) const fn send_data(&mut self, len: usize) -> (u32, u32) {
        let seq = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(len as u32);
        (seq, self.rcv_nxt)
    }

    pub(crate) const fn observe(&mut self, seq: u32, len: usize) -> (u32, u32, u32) {
        advance_rcv(&mut self.rcv_nxt, seq, len);
        self.unacked = self.unacked.wrapping_add(len as u32);
        (self.snd_nxt, self.rcv_nxt, self.unacked)
    }

    pub(crate) const fn reset_unacked(&mut self) {
        self.unacked = 0;
    }

    pub(crate) const fn handshake(&self) -> (u32, u32) {
        (self.snd_isn, self.rcv_nxt)
    }

    pub(crate) const fn controls(&self) -> (u32, u32) {
        (self.snd_nxt, self.rcv_nxt)
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.last_rx.elapsed() >= Duration::from_secs(300)
    }
}

#[cfg(test)]
mod test;
