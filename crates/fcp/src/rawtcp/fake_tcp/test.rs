#![allow(clippy::indexing_slicing)]

use super::*;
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
    for (src, dst, header_len) in [
        (addr(40000), addr(9000), Ipv4Header::MIN_LEN),
        (ipv6_addr(40000), ipv6_addr(9000), Ipv6Header::LEN),
    ] {
        let packet = build_packet(src, dst, 0x1122_3344, 0x5566_7788, PSH | ACK, &payload);
        assert!(packet.is_ok());
        let packet = packet.unwrap_or_default();
        assert_eq!(
            packet.len(),
            header_len + TcpHeader::MIN_LEN + payload.len()
        );
        let segment = SlicedPacket::from_ip(&packet)
            .ok()
            .and_then(|sliced| segment_from_sliced(&sliced, 0));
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
    let oversized = build_packet(addr(1), addr(2), 0, 0, ACK, &[0; 1461]);
    assert!(oversized.is_err());
    let ipv6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        1,
    );
    assert!(build_packet(ipv6, addr(2), 0, 0, ACK, &[]).is_err());
}

#[test]
fn established_client_advances_send_and_receive() {
    let mut client = Session {
        snd_isn: 100,
        snd_nxt: 101,
        rcv_nxt: 101,
        unacked: 0,
        last_rx: Instant::now(),
    };
    assert_eq!(client.send_data(0), (101, 101));
    assert_eq!(client.send_data(10), (101, 101));
    assert_eq!(client.snd_nxt, 111);
    assert_eq!(client.observe(5000, 20), (111, 5020, 20));
    assert_eq!(client.rcv_nxt, 5020);
    assert_eq!(client.observe(5000, 20), (111, 5020, 40));
}

#[test]
fn server_session_answers_and_bookkeeps() {
    let mut session = Session::new(0x0BAD_0000);
    assert_eq!(session.rcv_nxt, 0x0BAD_0001);
    assert_eq!(session.observe(0x0BAD_0000, 100).1, 0x0BAD_0064);
    assert_eq!(session.observe(0x0BAD_0000, 100).1, 0x0BAD_0064);
    assert_eq!(session.send_data(30).0, session.snd_isn.wrapping_add(1));
    assert_eq!(session.snd_nxt, session.snd_isn.wrapping_add(31));
    assert_eq!(session.rcv_nxt, 0x0BAD_0064);
    assert!(!session.is_idle());
}

#[test]
fn unacked_crosses_the_ack_threshold_then_resets() {
    let mut session = Session::new(1);
    assert_eq!(
        session.observe(1, ACK_THRESHOLD as usize / 2).2,
        ACK_THRESHOLD / 2
    );
    assert!(session.observe(2, ACK_THRESHOLD as usize / 2).2 >= ACK_THRESHOLD);
    session.reset_unacked();
    assert_eq!(session.observe(3, 10).2, 10);
}

#[test]
fn syn_carries_mss_and_window_scale() {
    let syn = build_packet(addr(40000), addr(9000), 5, 0, SYN, &[]).unwrap_or_default();
    assert_eq!(syn.len(), 48);
    assert_eq!(
        &syn[40..48],
        &[0x02, 0x04, 0x05, 0xB4, 0x03, 0x03, 0x07, 0x00]
    );
    let segment = SlicedPacket::from_ip(&syn)
        .ok()
        .and_then(|sliced| segment_from_sliced(&sliced, 0));
    assert!(segment.is_some(), "SYN segment must parse");
    let Some(segment) = segment else { return };
    assert_eq!(segment.flags, SYN);
    assert_eq!(segment.payload.len(), 0);
    let syn_ack = build_packet(addr(9000), addr(40000), 7, 6, SYN | ACK, &[]).unwrap_or_default();
    assert_eq!(syn_ack.len(), 48);
    assert_eq!(
        &syn_ack[40..48],
        &[0x02, 0x04, 0x05, 0xB4, 0x03, 0x03, 0x07, 0x00]
    );
    let segment = SlicedPacket::from_ip(&syn_ack)
        .ok()
        .and_then(|sliced| segment_from_sliced(&sliced, 0));
    assert!(segment.is_some(), "SYN-ACK segment must parse");
    let Some(segment) = segment else { return };
    assert_eq!(segment.flags, SYN | ACK);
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
    assert_eq!(
        unknown_reset(&keepalive),
        Some((0x1111_1111, 0x0BAD_F00D, RST | ACK))
    );
    let bare = Segment {
        src: addr(40000),
        dst: addr(9000),
        seq: 10,
        ack_num: 0,
        flags: PSH,
        payload: b"data".to_vec(),
    };
    assert_eq!(unknown_reset(&bare), Some((0, 0, RST)));
    let fin_data = Segment {
        src: addr(40000),
        dst: addr(9000),
        seq: 10,
        ack_num: 99,
        flags: PSH | ACK | FIN,
        payload: b"data".to_vec(),
    };
    assert_eq!(unknown_reset(&fin_data), Some((99, 15, RST | ACK)));
    let packet = build_packet(addr(9000), addr(40000), 99, 15, RST | ACK, &[]);
    assert!(packet.is_ok());
    let reset = Segment {
        src: addr(40000),
        dst: addr(9000),
        seq: 0,
        ack_num: 0,
        flags: RST,
        payload: Vec::new(),
    };
    assert!(unknown_reset(&reset).is_none());
    let syn = Segment {
        src: addr(40000),
        dst: addr(9000),
        seq: 0,
        ack_num: 0,
        flags: SYN,
        payload: Vec::new(),
    };
    assert!(unknown_reset(&syn).is_none());
}

#[test]
fn idle_sessions_cross_the_reap_threshold() {
    let mut session = Session::new(1);
    let Some(past) = Instant::now().checked_sub(Duration::from_secs(300)) else {
        return;
    };
    session.last_rx = past;
    assert!(session.is_idle());
}
