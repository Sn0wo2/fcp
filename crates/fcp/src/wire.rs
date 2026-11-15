#![allow(clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU32, Ordering};

use bytes::{Buf, Bytes};
use internet_checksum::checksum;

pub(crate) const FRAME_HEADER_LEN: usize = 3;
pub(crate) const FRAME_DATA: u8 = 0;
pub(crate) const FRAME_FIN: u8 = 1;
pub(crate) const FRAME_HELLO: u8 = 2;
pub(crate) const FRAME_HELLO_ACK: u8 = 3;
pub(crate) const FRAME_RST: u8 = 4;
pub(crate) const HELLO_FRAME: [u8; 3] = [FRAME_HELLO, 0, 0];
pub(crate) const HELLO_ACK_FRAME: [u8; 3] = [3, 0, 0];
pub(crate) const FIN_FRAME: [u8; 3] = [FRAME_FIN, 0, 0];

pub(crate) const FAKE_HEADER_LEN: usize = 20;

#[derive(Debug)]
pub(crate) struct FakeShape {
    tx_seq: AtomicU32,
    rx_seq: AtomicU32,
    local_port: u16,
    remote_port: u16,
}

impl FakeShape {
    pub(crate) const fn new(seed: u32, local_port: u16, remote_port: u16) -> Self {
        Self {
            tx_seq: AtomicU32::new(seed),
            rx_seq: AtomicU32::new(0),
            local_port,
            remote_port,
        }
    }

    pub(crate) fn observe(&self, seq: u32) {
        self.rx_seq.store(seq, Ordering::Relaxed);
    }

    pub(crate) fn seal(&self, payload: &[u8], out: &mut Vec<u8>) {
        let seq = self
            .tx_seq
            .fetch_add((payload.len() as u32).max(1), Ordering::Relaxed);
        let ack = self.rx_seq.load(Ordering::Relaxed).wrapping_add(1);
        let base = out.len();
        out.extend_from_slice(&self.local_port.to_be_bytes());
        out.extend_from_slice(&self.remote_port.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ack.to_be_bytes());
        out.push(0x50);
        out.push(0x08 | 0x10);
        out.extend_from_slice(&u16::MAX.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(payload);
        let sum = checksum(&out[base..]);
        out[base + 16..base + 18].copy_from_slice(&sum);
    }

    pub(crate) fn unseal(datagram: &mut [u8]) -> Option<(&mut [u8], u32)> {
        if datagram.len() < FAKE_HEADER_LEN {
            return None;
        }
        let received = [datagram[16], datagram[17]];
        datagram[16..18].fill(0);
        if received != checksum(datagram) {
            return None;
        }
        let seq = u32::from_be_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
        Some((&mut datagram[FAKE_HEADER_LEN..], seq))
    }
}

pub(crate) fn parse_frames(datagram: &[u8]) -> Option<Vec<(u8, Bytes)>> {
    let mut cursor = datagram;
    let mut frames = Vec::new();
    loop {
        if cursor.is_empty() {
            return Some(frames);
        }
        if cursor.len() < FRAME_HEADER_LEN {
            return None;
        }
        let tag = cursor[0];
        let length = u16::from_be_bytes([cursor[1], cursor[2]]) as usize;
        if length > 16 * 1024 || cursor.len() < FRAME_HEADER_LEN + length {
            return None;
        }
        frames.push((
            tag,
            Bytes::copy_from_slice(&cursor[FRAME_HEADER_LEN..FRAME_HEADER_LEN + length]),
        ));
        cursor.advance(FRAME_HEADER_LEN + length);
    }
}
