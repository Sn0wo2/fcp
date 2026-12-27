use std::{fmt, str::FromStr};

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[allow(clippy::module_name_repetitions)]
pub enum EndpointError {
    #[error("expected protocol://host:port")]
    MissingScheme,
    #[error(
        "unsupported protocol {0}; use tcp, fcp, fcp+repair or udp, with optional +retry on datagram outbounds"
    )]
    UnsupportedProtocol(String),
    #[error("expected a host and nonzero port, with IPv6 in brackets")]
    InvalidAddress,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Protocol {
    Tcp,
    Fcp { repair: bool },
    Udp,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Endpoint {
    pub(crate) protocol: Protocol,
    pub(crate) retry: bool,
    pub(crate) address: String,
}

impl FromStr for Endpoint {
    type Err = EndpointError;

    fn from_str(value: &str) -> Result<Self, EndpointError> {
        let Some((scheme, address)) = value.split_once("://") else {
            return Err(EndpointError::MissingScheme);
        };
        let retry = scheme.ends_with("+retry");
        let protocol = match scheme.strip_suffix("+retry").unwrap_or(scheme) {
            "tcp" if !retry => Protocol::Tcp,
            "fcp" => Protocol::Fcp { repair: false },
            "fcp+repair" => Protocol::Fcp { repair: true },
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
            retry,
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
            Protocol::Fcp { repair: false } => "fcp",
            Protocol::Fcp { repair: true } => "fcp+repair",
            Protocol::Udp => "udp",
        };
        let retry = if self.retry { "+retry" } else { "" };
        write!(f, "{scheme}{retry}://{}", self.address)
    }
}
