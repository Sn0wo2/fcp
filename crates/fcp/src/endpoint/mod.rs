use std::{fmt, str::FromStr};

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[allow(clippy::module_name_repetitions)]
pub enum EndpointError {
    #[error("expected protocol://host:port")]
    MissingScheme,
    #[error("unsupported protocol {0}; use tcp, fcp or udp")]
    UnsupportedProtocol(String),
    #[error("expected a host and nonzero port, with IPv6 in brackets")]
    InvalidAddress,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Protocol {
    Tcp,
    Fcp,
    Udp,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Endpoint {
    pub(crate) protocol: Protocol,
    pub(crate) address: String,
}

impl FromStr for Endpoint {
    type Err = EndpointError;

    fn from_str(value: &str) -> Result<Self, EndpointError> {
        let Some((scheme, address)) = value.split_once("://") else {
            return Err(EndpointError::MissingScheme);
        };
        let protocol = match scheme {
            "tcp" => Protocol::Tcp,
            "fcp" => Protocol::Fcp,
            "udp" => Protocol::Udp,
            _ => return Err(EndpointError::UnsupportedProtocol(scheme.to_owned())),
        };
        let authority = address
            .parse::<http::uri::Authority>()
            .map_err(|_| EndpointError::InvalidAddress)?;
        if authority.host().is_empty()
            || address.contains('@')
            || authority.port_u16().unwrap_or_default() == 0
            || (authority.host().starts_with('[')
                && address.parse::<std::net::SocketAddr>().is_err())
        {
            return Err(EndpointError::InvalidAddress);
        }
        Ok(Self {
            protocol,
            address: address.to_owned(),
        })
    }
}

impl TryFrom<String> for Endpoint {
    type Error = EndpointError;

    fn try_from(value: String) -> Result<Self, EndpointError> {
        value.parse()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Fcp => "fcp",
            Protocol::Udp => "udp",
        };
        write!(f, "{scheme}://{}", self.address)
    }
}
