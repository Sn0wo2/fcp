use serde::Deserialize;

use crate::endpoint::Endpoint;

#[cfg(target_os = "linux")]
pub(crate) static SOCKET_EBPF: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
pub fn enable_socket_ebpf() {
    SOCKET_EBPF.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs)]
pub struct Config {
    #[serde(default)]
    pub network: Network,
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub route: RouteConfig,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::module_name_repetitions)]
pub struct InboundConfig {
    pub tag: String,
    pub listen: Endpoint,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::module_name_repetitions)]
pub struct OutboundConfig {
    pub tag: String,
    pub endpoints: Vec<Endpoint>,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::module_name_repetitions)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(rename = "final")]
    pub final_outbound: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs)]
pub struct RouteRule {
    pub inbound: String,
    pub outbound: String,
}

const fn default_max_connections() -> usize {
    128
}

const fn default_connect_timeout() -> u64 {
    3000
}

pub(crate) static PATH_MTU: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1500);

pub fn set_path_mtu(mtu: u16) -> std::io::Result<()> {
    if mtu < 68 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path MTU must be at least 68 bytes",
        ));
    }
    PATH_MTU.store(mtu, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::struct_excessive_bools)]
pub struct Network {
    pub tfo: bool,
    pub mptcp: bool,
    pub splice: bool,
    pub tcp_nodelay: bool,
    pub keepalive_secs: Option<std::num::NonZeroU32>,
    pub recv_buffer: Option<std::num::NonZeroU32>,
    pub send_buffer: Option<std::num::NonZeroU32>,
}
