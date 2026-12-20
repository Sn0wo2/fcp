#![deny(unsafe_code)]

pub mod config;
pub mod endpoint;
mod pipe;
#[allow(unsafe_code)]
mod platform;
mod rawtcp;
pub mod router;
mod udp;
mod utils;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    #[error("{0}: {1}")]
    Setup(String, #[source] Box<dyn std::error::Error + Send + Sync>),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Task(#[from] tokio::task::JoinError),
    #[error("{0}")]
    Platform(String),
}

#[derive(Clone, Copy, Debug)]
#[allow(clippy::exhaustive_enums)]
pub enum QueueOverflow {
    Datagram,
    FcpAccept,
    UdpAccept,
}

use std::sync::atomic::{AtomicUsize, Ordering};

static INVALID_DATAGRAMS: AtomicUsize = AtomicUsize::new(0);
#[must_use]
pub fn invalid_datagrams() -> usize {
    INVALID_DATAGRAMS.load(Ordering::Relaxed)
}

static DATAGRAM: AtomicUsize = AtomicUsize::new(0);
static FCP_ACCEPT: AtomicUsize = AtomicUsize::new(0);
static UDP_ACCEPT: AtomicUsize = AtomicUsize::new(0);

impl QueueOverflow {
    pub fn total(self) -> usize {
        match self {
            Self::Datagram => &DATAGRAM,
            Self::FcpAccept => &FCP_ACCEPT,
            Self::UdpAccept => &UDP_ACCEPT,
        }
        .load(Ordering::Relaxed)
    }

    fn record(self) {
        let dropped = match self {
            Self::Datagram => &DATAGRAM,
            Self::FcpAccept => &FCP_ACCEPT,
            Self::UdpAccept => &UDP_ACCEPT,
        }
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
        if dropped.is_power_of_two() {
            tracing::warn!(queue = ?self, dropped, "queue overflow");
        }
    }
}
mod tcp;
