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
