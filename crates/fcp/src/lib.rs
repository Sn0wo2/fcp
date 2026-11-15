pub mod endpoint;
pub mod inbound;
pub mod outbound;
pub mod raw;
mod rawtcp;
pub mod transport;
mod udpedge;
mod unreliable;
mod utils;
mod wire;

use etherparse::{Ipv4Header, Ipv6Header, UdpHeader};

use wire::{FAKE_HEADER_LEN, FRAME_HEADER_LEN};

pub const DEFAULT_PATH_MTU: u32 = 1500;

pub const MAX_FUDP_DATAGRAM_SIZE: usize = max_fudp_datagram_for(DEFAULT_PATH_MTU, true);

pub const MAX_FUDP_DATAGRAM_SIZE_IPV6: usize = max_fudp_datagram_for(DEFAULT_PATH_MTU, false);

pub const fn max_fudp_datagram_for(path_mtu: u32, ipv4: bool) -> usize {
    ((path_mtu.saturating_sub(
        ((if ipv4 {
            Ipv4Header::MIN_LEN
        } else {
            Ipv6Header::LEN
        }) + UdpHeader::LEN) as u32,
    )) as usize)
        .saturating_sub(FAKE_HEADER_LEN + FRAME_HEADER_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_budgets_fit_standard_mtu_udp_payloads() {
        assert_eq!(MAX_FUDP_DATAGRAM_SIZE, 1449);
        assert_eq!(MAX_FUDP_DATAGRAM_SIZE_IPV6, 1429);
        assert_eq!(
            max_fudp_datagram_for(DEFAULT_PATH_MTU, true),
            MAX_FUDP_DATAGRAM_SIZE
        );
        assert_eq!(
            max_fudp_datagram_for(DEFAULT_PATH_MTU, false),
            MAX_FUDP_DATAGRAM_SIZE_IPV6
        );
        assert_eq!(max_fudp_datagram_for(1400, true), 1400 - 20 - 8 - 23);
        assert_eq!(max_fudp_datagram_for(100, false), 100 - 40 - 8 - 23);
        assert_eq!(max_fudp_datagram_for(0, true), 0);
    }
}
