use std::{fmt, str::FromStr};

use anyhow::{Result, bail};
use serde::Deserialize;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Protocol {
    Fcp,
    Udp,
    UdpRetry,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Endpoint {
    pub(crate) protocol: Protocol,
    pub(crate) address: String,
}

impl FromStr for Endpoint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let Some((scheme, address)) = value.split_once("://") else {
            bail!("expected protocol://host:port");
        };
        let protocol = match scheme {
            "fcp" => Protocol::Fcp,
            "udp" => Protocol::Udp,
            "udp+retry" => Protocol::UdpRetry,
            _ => bail!("unsupported protocol {scheme}; use fcp, udp or udp+retry"),
        };
        if address.is_empty()
            || address.contains(['/', '?', '#', '@', ' ', '\t', '\r', '\n'])
            || !address.rsplit_once(':').is_some_and(|(host, port)| {
                !host.is_empty() && port.parse::<u16>().is_ok_and(|port| port != 0)
            })
        {
            bail!("expected a host and nonzero port, with IPv6 in brackets");
        }
        if address.matches(':').count() > 1 && !address.starts_with('[') {
            bail!("IPv6 addresses must be enclosed in brackets");
        }
        Ok(Self {
            protocol,
            address: address.to_owned(),
        })
    }
}

impl TryFrom<String> for Endpoint {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.protocol {
            Protocol::Fcp => "fcp",
            Protocol::Udp => "udp",
            Protocol::UdpRetry => "udp+retry",
        };
        write!(f, "{scheme}://{}", self.address)
    }
}
