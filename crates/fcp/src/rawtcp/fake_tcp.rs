#![allow(clippy::single_call_fn)]

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};

use etherparse::{
    IpNumber, Ipv4Header, Ipv6FlowLabel, Ipv6Header, NetSlice, SlicedPacket, TcpHeader,
    TcpOptionElement, TransportSlice,
};
use rand::random;

pub(crate) const FIN: u8 = 0x01;
pub(crate) const SYN: u8 = 0x02;
pub(crate) const RST: u8 = 0x04;
pub(crate) const PSH: u8 = 0x08;
pub(crate) const ACK: u8 = 0x10;

pub(crate) const WINDOW: u16 = u16::MAX;

pub(crate) const fn mss_for(path_mtu: u32, ipv6: bool) -> u16 {
    let ip_header_len = if ipv6 {
        Ipv6Header::LEN
    } else {
        Ipv4Header::MIN_LEN
    };
    let max_payload = if ipv6 {
        u16::MAX as usize - TcpHeader::MIN_LEN
    } else {
        u16::MAX as usize - ip_header_len - TcpHeader::MIN_LEN
    };
    let payload = path_mtu.saturating_sub((ip_header_len + TcpHeader::MIN_LEN) as u32);
    if payload > max_payload as u32 {
        max_payload as u16
    } else {
        payload as u16
    }
}

const IP_TTL: u8 = 64;

static IP_ID: AtomicU16 = AtomicU16::new(0);

pub(crate) struct Segment {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) seq: u32,
    pub(crate) ack_num: u32,
    pub(crate) flags: u8,
    pub(crate) payload: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack_num: u32,
    flags: u8,
    window: u16,
    mss: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if src.is_ipv4() != dst.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FCP source and destination address families must match",
        ));
    }
    if payload.len() > usize::from(mss) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("FCP segment payload exceeds the {mss}-byte path budget"),
        ));
    }
    let mut tcp = TcpHeader::new(src.port(), dst.port(), seq, window);
    tcp.acknowledgment_number = ack_num;
    tcp.fin = flags & FIN != 0;
    tcp.syn = flags & SYN != 0;
    tcp.rst = flags & RST != 0;
    tcp.psh = flags & PSH != 0;
    tcp.ack = flags & ACK != 0;
    if tcp.syn {
        if mss == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FCP path MTU is too small to advertise an MSS",
            ));
        }
        tcp.set_options(&[TcpOptionElement::MaximumSegmentSize(mss)])
            .map_err(io::Error::other)?;
    }
    let Ok(payload_length) = u16::try_from(tcp.header_len() + payload.len()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FCP segment exceeds the 65535-byte IP payload budget",
        ));
    };
    let mut packet = Vec::with_capacity(
        (if src.is_ipv4() {
            Ipv4Header::MIN_LEN
        } else {
            Ipv6Header::LEN
        }) + tcp.header_len()
            + 20
            + payload.len(),
    );
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            let mut ip = Ipv4Header::new(
                payload_length,
                IP_TTL,
                IpNumber::TCP,
                src_ip.octets(),
                dst_ip.octets(),
            )
            .map_err(io::Error::other)?;
            ip.dont_fragment = true;
            ip.identification = IP_ID.fetch_add(1, Ordering::Relaxed);
            tcp.checksum = tcp
                .calc_checksum_ipv4(&ip, payload)
                .map_err(io::Error::other)?;
            ip.write(&mut packet)?;
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            let ip = Ipv6Header {
                traffic_class: 0,
                flow_label: Ipv6FlowLabel::default(),
                payload_length,
                next_header: IpNumber::TCP,
                hop_limit: IP_TTL,
                source: src_ip.octets(),
                destination: dst_ip.octets(),
            };
            tcp.checksum = tcp
                .calc_checksum_ipv6(&ip, payload)
                .map_err(io::Error::other)?;
            ip.write(&mut packet)?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FCP source and destination address families must match",
            ));
        }
    }
    tcp.write(&mut packet)?;
    packet.extend_from_slice(payload);
    Ok(packet)
}

#[cfg(any(
    target_os = "windows",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) fn parse_ip(packet: &[u8]) -> Option<Segment> {
    SlicedPacket::from_ip(packet).map_or(None, |sliced| segment_from_sliced(&sliced))
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) fn parse_ethernet(frame: &[u8]) -> Option<Segment> {
    SlicedPacket::from_ethernet(frame).map_or(None, |sliced| segment_from_sliced(&sliced))
}

fn segment_from_sliced(sliced: &SlicedPacket<'_>) -> Option<Segment> {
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
    Some(Segment {
        src: SocketAddr::new(src, tcp.source_port()),
        dst: SocketAddr::new(dst, tcp.destination_port()),
        seq: tcp.sequence_number(),
        ack_num: tcp.acknowledgment_number(),
        flags,
        payload: tcp.payload().to_vec(),
    })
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

pub(crate) struct EstablishedClient {
    pub(crate) snd_nxt: u32,
    pub(crate) rcv_nxt: u32,
    pub(crate) mss: u16,
}

impl EstablishedClient {
    pub(crate) const fn send_data(&mut self, len: usize) -> u32 {
        let seq = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(len as u32);
        seq
    }

    pub(crate) const fn observe(&mut self, seq: u32, len: usize) -> u32 {
        advance_rcv(&mut self.rcv_nxt, seq, len);
        self.rcv_nxt
    }
}

pub(crate) struct ServerSession {
    pub(crate) snd_isn: u32,
    pub(crate) snd_nxt: u32,
    pub(crate) rcv_nxt: u32,
    pub(crate) mss: u16,
    pub(crate) last_rx: Instant,
}

impl ServerSession {
    pub(crate) fn new(client_seq: u32, mss: u16) -> Self {
        let snd_isn = random();
        Self {
            snd_isn,
            snd_nxt: snd_isn.wrapping_add(1),
            rcv_nxt: client_seq.wrapping_add(1),
            mss,
            last_rx: Instant::now(),
        }
    }

    pub(crate) const fn observe(&mut self, seq: u32, len: usize) -> u32 {
        advance_rcv(&mut self.rcv_nxt, seq, len);
        self.rcv_nxt
    }

    pub(crate) const fn send_data(&mut self, len: usize) -> u32 {
        let seq = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(len as u32);
        seq
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.last_rx.elapsed() >= Duration::from_secs(300)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;
    use crate::DEFAULT_PATH_MTU;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port)
    }

    #[test]
    fn sequence_ordering_handles_wraparound() {
        let mut rcv = 100;
        advance_rcv(&mut rcv, 50, 40);
        assert_eq!(rcv, 100);
        advance_rcv(&mut rcv, 0, 40);
        assert_eq!(rcv, 100);
        rcv = 0xFFFF_FFF0;
        advance_rcv(&mut rcv, 0xFFFF_FFF0, 20);
        assert_eq!(rcv, 4);
        rcv = 0;
        advance_rcv(&mut rcv, 0x8000_0000, 1);
        assert_eq!(rcv, 0);
    }

    #[test]
    fn receive_position_advances_monotonically() {
        let mut rcv = 100;
        advance_rcv(&mut rcv, 100, 50);
        assert_eq!(rcv, 150);
        advance_rcv(&mut rcv, 100, 50);
        assert_eq!(rcv, 150);
        advance_rcv(&mut rcv, 0, 40);
        assert_eq!(rcv, 150);
        advance_rcv(&mut rcv, 150, 0);
        assert_eq!(rcv, 150);
        advance_rcv(&mut rcv, 200, 25);
        assert_eq!(rcv, 225);
    }

    #[test]
    fn packet_roundtrip_preserves_segment_fields() {
        let payload = b"fake tcp payload".to_vec();
        let ipv6_addr = |port| {
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                port,
            )
        };
        for (src, dst, ipv6, header_len) in [
            (addr(40000), addr(9000), false, Ipv4Header::MIN_LEN),
            (ipv6_addr(40000), ipv6_addr(9000), true, Ipv6Header::LEN),
        ] {
            let packet = build_packet(
                src,
                dst,
                0x1122_3344,
                0x5566_7788,
                PSH | ACK,
                WINDOW,
                mss_for(DEFAULT_PATH_MTU, ipv6),
                &payload,
            );
            assert!(packet.is_ok());
            let packet = packet.unwrap_or_default();
            assert_eq!(
                packet.len(),
                header_len + TcpHeader::MIN_LEN + payload.len()
            );
            let segment = parse_for_tests(&packet);
            assert!(segment.is_some());
            let Some(segment) = segment else { return };
            assert_eq!(segment.src, src);
            assert_eq!(segment.dst, dst);
            assert_eq!(segment.seq, 0x1122_3344);
            assert_eq!(segment.ack_num, 0x5566_7788);
            assert!(segment.flags & (SYN | ACK) != (SYN | ACK));
            assert_eq!(segment.flags, PSH | ACK);
            assert_eq!(segment.payload, payload);
        }
    }

    #[test]
    fn build_rejects_oversized_and_mismatched_families() {
        let oversized = build_packet(
            addr(1),
            addr(2),
            0,
            0,
            ACK,
            WINDOW,
            mss_for(DEFAULT_PATH_MTU, false),
            &[0; 1461],
        );
        assert!(oversized.is_err());
        let ipv6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            1,
        );
        assert!(build_packet(ipv6, addr(2), 0, 0, ACK, WINDOW, 1460, &[]).is_err());
    }

    #[test]
    fn established_client_advances_send_and_receive() {
        let mut client = EstablishedClient {
            snd_nxt: 101,
            rcv_nxt: 101,
            mss: 1460,
        };
        assert_eq!(client.send_data(0), 101);
        assert_eq!(client.send_data(10), 101);
        assert_eq!(client.snd_nxt, 111);
        assert_eq!(client.observe(5000, 20), 5020);
        assert_eq!(client.rcv_nxt, 5020);
        assert_eq!(client.observe(5000, 20), 5020);
    }

    #[test]
    fn server_session_answers_and_bookkeeps() {
        let mut session = ServerSession::new(0x0BAD_0000, mss_for(DEFAULT_PATH_MTU, false));
        assert_eq!(session.rcv_nxt, 0x0BAD_0001);
        assert_eq!(session.observe(0x0BAD_0000, 100), 0x0BAD_0064);
        assert_eq!(session.observe(0x0BAD_0000, 100), 0x0BAD_0064);
        assert_eq!(session.send_data(30), session.snd_isn.wrapping_add(1));
        assert_eq!(session.snd_nxt, session.snd_isn.wrapping_add(31));
        assert_eq!(session.rcv_nxt, 0x0BAD_0064);
        assert!(!session.is_idle());
    }

    #[test]
    fn handshake_segments_advertise_mss() {
        let mss = mss_for(DEFAULT_PATH_MTU, false);
        assert_eq!(mss, 1460);
        assert_eq!(mss_for(1400, false), 1360);
        assert_eq!(mss_for(0, false), 0);
        assert_eq!(mss_for(DEFAULT_PATH_MTU, true), 1440);
        let syn =
            build_packet(addr(40000), addr(9000), 5, 0, SYN, WINDOW, mss, &[]).unwrap_or_default();
        assert_eq!(syn.len(), 44);
        let segment = parse_for_tests(&syn);
        let Some(segment) = segment else { return };
        assert_eq!(segment.flags, SYN);
        assert_eq!(segment.payload.len(), 0);
        assert_eq!(&syn[40..44], &[0x02, 0x04, 0x05, 0xB4]);
        let syn_ack = build_packet(addr(9000), addr(40000), 7, 6, SYN | ACK, WINDOW, mss, &[])
            .unwrap_or_default();
        assert_eq!(syn_ack.len(), 44);
        assert_eq!(&syn_ack[40..44], &[0x02, 0x04, 0x05, 0xB4]);
        assert!(build_packet(addr(1), addr(2), 0, 0, SYN, WINDOW, 0, &[]).is_err());
    }

    #[test]
    fn unknown_peer_resets_are_bounded_and_correct() {
        let keepalive = Segment {
            src: addr(40000),
            dst: addr(9000),
            seq: 0x0BAD_F00D,
            ack_num: 0x1111_1111,
            flags: ACK,
            payload: Vec::new(),
        };
        let Some((seq, ack_num, flags)) = unknown_reset(&keepalive) else {
            return;
        };
        assert_eq!(seq, 0x1111_1111);
        assert_eq!(ack_num, 0x0BAD_F00D);
        assert_eq!(flags, RST | ACK);
        let bare = Segment {
            src: addr(40000),
            dst: addr(9000),
            seq: 10,
            ack_num: 0,
            flags: PSH,
            payload: b"data".to_vec(),
        };
        let Some((seq, ack_num, flags)) = unknown_reset(&bare) else {
            return;
        };
        assert_eq!((seq, ack_num, flags), (0, 0, RST));
        let fin_data = Segment {
            src: addr(40000),
            dst: addr(9000),
            seq: 10,
            ack_num: 99,
            flags: PSH | ACK | FIN,
            payload: b"data".to_vec(),
        };
        let Some((seq, ack_num, flags)) = unknown_reset(&fin_data) else {
            return;
        };
        assert_eq!(seq, 99);
        assert_eq!(ack_num, 15);
        assert_eq!(flags, RST | ACK);
        assert!(
            unknown_reset(&Segment {
                src: addr(40000),
                dst: addr(9000),
                seq: 0,
                ack_num: 0,
                flags: RST,
                payload: Vec::new(),
            })
            .is_none()
        );
        assert!(
            unknown_reset(&Segment {
                src: addr(40000),
                dst: addr(9000),
                seq: 0,
                ack_num: 0,
                flags: SYN,
                payload: Vec::new(),
            })
            .is_none()
        );
        let packet = build_packet(
            addr(9000),
            addr(40000),
            seq,
            ack_num,
            flags,
            WINDOW,
            mss_for(DEFAULT_PATH_MTU, false),
            &[],
        );
        assert!(packet.is_ok());
    }

    #[test]
    fn idle_sessions_cross_the_reap_threshold() {
        let mut session = ServerSession::new(1, mss_for(DEFAULT_PATH_MTU, false));
        let Some(past) = Instant::now().checked_sub(Duration::from_secs(300)) else {
            return;
        };
        session.last_rx = past;
        assert!(session.is_idle());
    }

    #[cfg(target_os = "windows")]
    fn parse_for_tests(packet: &[u8]) -> Option<Segment> {
        parse_ip(packet)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn parse_for_tests(packet: &[u8]) -> Option<Segment> {
        let ethertype = if packet.first()? >> 4 == 4 {
            0x0800_u16
        } else {
            0x86dd_u16
        };
        let mut frame = Vec::with_capacity(14 + packet.len());
        frame.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(packet);
        parse_ethernet(&frame)
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
    fn parse_for_tests(packet: &[u8]) -> Option<Segment> {
        SlicedPacket::from_ip(packet).map_or(None, |sliced| segment_from_sliced(&sliced))
    }
}
