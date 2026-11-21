use serde::{Deserialize, Serialize};

use fcp::endpoint::Endpoint;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs)]
pub struct Config {
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub route: RouteConfig,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::module_name_repetitions)]
pub struct InboundConfig {
    pub tag: String,
    pub listen: Endpoint,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::module_name_repetitions)]
pub struct OutboundConfig {
    pub tag: String,
    pub endpoints: Vec<Endpoint>,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::exhaustive_structs, clippy::module_name_repetitions)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(rename = "final")]
    pub final_outbound: String,
}

#[derive(Debug, Deserialize, Serialize)]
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
