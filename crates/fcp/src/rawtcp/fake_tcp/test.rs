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
        let packet = build_headers(src, dst, 0x1122_3344, 0x5566_7788, PSH | ACK, &payload);
        assert!(packet.is_ok());
        let packet = [packet.unwrap_or_default().as_slice(), &payload].concat();
        assert_eq!(
            packet.len(),
            header_len + TcpHeader::MIN_LEN + MARKER.len() + payload.len()
        );
        let segment = SlicedPacket::from_ip(&packet)
            .ok()
            .and_then(|sliced| segment_from_sliced(&sliced, 0, bytes::Bytes::copy_from_slice));
        assert!(segment.is_some());
        let Some(segment) = segment else { return };
        assert_eq!(segment.src, src);
        assert_eq!(segment.dst, dst);
        assert_eq!(segment.seq, 0x1122_3344);
        assert_eq!(
            u32::from_be_bytes(
                packet[header_len + 8..header_len + 12]
                    .try_into()
                    .unwrap_or_default()
            ),
            0x5566_7788
        );
        assert!(segment.flags & (SYN | ACK) != (SYN | ACK));
        assert_eq!(segment.flags, PSH | ACK);
        assert_eq!(segment.payload, payload);
    }
}

#[test]
fn build_rejects_oversized_and_mismatched_families() {
    let oversized = build_headers(addr(1), addr(2), 0, 0, ACK, &[0; 1461]);
    assert!(oversized.is_err());
    let ipv6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        1,
    );
    assert!(build_headers(ipv6, addr(2), 0, 0, ACK, &[]).is_err());
}

#[test]
#[allow(clippy::panic_in_result_fn)]
fn data_needs_no_handshake() -> io::Result<()> {
    for (flags, data) in [
        (SYN | PSH, &b"hello"[..]),
        (PSH, &b"later"[..]),
        (PSH | ACK, &b""[..]),
    ] {
        let header = build_headers(addr(1000), addr(2000), u32::MAX, 0, flags, data)?;
        let mut frame = [header.as_slice(), data].concat();
        let parsed = SlicedPacket::from_ip(&frame).map_err(io::Error::other)?;
        let segment = segment_from_sliced(&parsed, 0, bytes::Bytes::copy_from_slice)
            .ok_or(io::ErrorKind::InvalidData)?;
        assert_eq!(segment.flags, flags);
        assert_eq!(segment.payload, data);
        let mut session = Session {
            seq: 1,
            ack: None,
            first: false,
        };
        session.observe(&segment);
        assert_eq!(
            session.ack,
            Some(u32::MAX.wrapping_add(u32::from(flags & SYN != 0) + data.len() as u32))
        );
        drop(parsed);
        frame[header.len() - 1] ^= 1;
        let parsed = SlicedPacket::from_ip(&frame).map_err(io::Error::other)?;
        assert!(segment_from_sliced(&parsed, 0, bytes::Bytes::copy_from_slice).is_none());
    }
    Ok(())
}

#[test]
#[ignore = "deterministic packet mutation campaign"]
#[allow(clippy::panic_in_result_fn)]
fn fuzz_ip_segments() -> io::Result<()> {
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    let mut rng = StdRng::seed_from_u64(9293);
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let header = build_headers(
            SocketAddr::new(ip, 1234),
            SocketAddr::new(ip, 5678),
            1,
            2,
            PSH | ACK,
            &[42; 64],
        )?;
        let seed = [header.as_slice(), &[42; 64]].concat();
        let mut packet = bytes::BytesMut::with_capacity(256);
        for _ in 0..100_000 {
            packet.clear();
            packet.extend_from_slice(&seed);
            for _ in 0..rng.random_range(1..=8) {
                packet[rng.random_range(0..seed.len())] ^= rng.random::<u8>();
            }
            if rng.random::<bool>() {
                packet.truncate(rng.random_range(0..seed.len()));
            }
            let bytes = packet.split().freeze();
            if let Ok(sliced) = SlicedPacket::from_ip(&bytes)
                && let Some(segment) = segment_from_sliced(&sliced, 0, |p| bytes.slice_ref(p))
            {
                assert!(segment.payload.len() <= bytes.len());
                assert_eq!(segment.src.is_ipv4(), segment.dst.is_ipv4());
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "UDP loopback and codec cost; run in release mode"]
#[allow(clippy::panic_in_result_fn, clippy::print_stdout)]
fn udp_codec_baseline() -> io::Result<()> {
    use std::{
        net::UdpSocket,
        time::{Duration, Instant},
    };
    let tx = UdpSocket::bind("127.0.0.1:0")?;
    let rx = UdpSocket::bind("127.0.0.1:0")?;
    let (src, dst) = (tx.local_addr()?, rx.local_addr()?);
    tx.connect(dst)?;
    rx.set_read_timeout(Some(Duration::from_secs(2)))?;
    for len in [64, 1200, 1400] {
        let payload = vec![42; len];
        let mut packet = Vec::with_capacity(1500);
        let mut buf = [0; 1500];
        let mut samples = [[0_u128; 7]; 2];
        for round in 0..8 {
            for i in 0..2 {
                let mode = (round + i) % 2;
                let start = Instant::now();
                for seq in 0..5000 {
                    let data = if mode == 0 {
                        payload.as_slice()
                    } else {
                        let h = build_headers(src, dst, seq, 1, PSH | ACK, &payload)?;
                        packet.clear();
                        packet.extend_from_slice(&h);
                        packet.extend_from_slice(&payload);
                        packet.as_slice()
                    };
                    assert_eq!(tx.send(data)?, data.len());
                    let n = rx.recv(&mut buf)?;
                    assert_eq!(n, data.len());
                    if mode == 1 {
                        let sliced = SlicedPacket::from_ip(&buf[..n]).map_err(io::Error::other)?;
                        let parsed = segment_from_sliced(&sliced, 0, |p| {
                            assert_eq!(p.len(), len);
                            bytes::Bytes::new()
                        });
                        assert!(std::hint::black_box(parsed).is_some());
                    }
                }
                if round > 0 {
                    samples[mode][round - 1] = start.elapsed().as_nanos() / 5000;
                }
            }
        }
        for times in &mut samples {
            times.sort_unstable();
        }
        let (udp, codec) = (samples[0][3], samples[1][3]);
        println!(
            "{len} bytes: UDP {udp} ns, UDP+codec {codec} ns, delta {} ns",
            codec as i128 - udp as i128
        );
    }
    Ok(())
}
