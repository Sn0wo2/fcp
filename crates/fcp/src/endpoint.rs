use std::{fmt, str::FromStr};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::utils::FORBIDDEN_CHARS;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Protocol {
    #[serde(rename = "fcp")]
    Fcp,
    #[serde(rename = "fudp")]
    Fudp,
    #[serde(rename = "udp")]
    Udp,
    #[serde(rename = "raw")]
    Raw,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fcp => "fcp",
            Self::Fudp => "fudp",
            Self::Udp => "udp",
            Self::Raw => "raw",
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
#[non_exhaustive]
pub struct Endpoint {
    pub protocol: Protocol,
    pub address: String,
}

impl FromStr for Endpoint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let Some((scheme, address)) = value.split_once("://") else {
            bail!("expected protocol://host:port");
        };
        let protocol = match scheme {
            "fcp" => Protocol::Fcp,
            "fudp" => Protocol::Fudp,
            "udp" => Protocol::Udp,
            "raw" => Protocol::Raw,
            _ => bail!("unsupported protocol {scheme}; use fcp, fudp, udp or raw"),
        };
        if protocol == Protocol::Raw {
            if address.is_empty() || address.contains(FORBIDDEN_CHARS) {
                bail!("expected a raw endpoint name");
            }
            return Ok(Self {
                protocol,
                address: address.to_owned(),
            });
        }
        if address.is_empty()
            || address.contains(FORBIDDEN_CHARS)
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

impl From<Endpoint> for String {
    fn from(value: Endpoint) -> Self {
        value.to_string()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.protocol, self.address)
    }
}
