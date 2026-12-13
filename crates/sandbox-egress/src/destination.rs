use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

/// Longest DNS name the allowlist accepts, in octets, as RFC 1035 limits it.
pub(crate) const MAX_NAME_LEN: usize = 253;
/// Longest DNS label, in octets.
const MAX_LABEL_LEN: usize = 63;

/// The host of a [`Destination`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Host {
    /// A DNS name in lowercase. The relay resolves it on the host when it connects.
    Name(String),
    /// An IP address. The relay connects to it without resolving anything.
    Address(IpAddr),
}

/// A `host:port` that the relay may connect to.
///
/// Names are lowercased when parsed, so comparisons are case-insensitive.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Destination {
    host: Host,
    port: NonZeroU16,
}

/// A destination text that is not a valid `host:port`.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum DestinationError {
    /// The text has no `:` before the port.
    #[error("`{text}` has no port")]
    MissingPort { text: String },
    /// The port is not a number from 1 to 65535.
    #[error("`{text}` has an invalid port")]
    InvalidPort { text: String },
    /// The host is neither a DNS name nor an IP address.
    #[error("`{text}` has an invalid host")]
    InvalidHost { text: String },
}

impl Destination {
    /// Parses `host:port`. The host is a DNS name, an IPv4 address, or an IPv6 address in square
    /// brackets. The port is a number from 1 to 65535.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError::MissingPort`] when there is no `:`,
    /// [`DestinationError::InvalidPort`] when the port is not a number from 1 to 65535, and
    /// [`DestinationError::InvalidHost`] when the host is not a valid name or address.
    pub fn parse(text: &str) -> Result<Self, DestinationError> {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| DestinationError::MissingPort {
                text: text.to_owned(),
            })?;
        Ok(Self {
            host: parse_host(host, text)?,
            port: port
                .parse::<NonZeroU16>()
                .map_err(|_| DestinationError::InvalidPort {
                    text: text.to_owned(),
                })?,
        })
    }

    /// Returns the host.
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// Returns the port.
    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Name(name) => write!(formatter, "{name}:{}", self.port),
            Host::Address(IpAddr::V4(address)) => write!(formatter, "{address}:{}", self.port),
            Host::Address(IpAddr::V6(address)) => write!(formatter, "[{address}]:{}", self.port),
        }
    }
}

/// Parses the host part of `text`. `text` is the whole destination, which is what an error names.
fn parse_host(host: &str, text: &str) -> Result<Host, DestinationError> {
    let invalid = || DestinationError::InvalidHost {
        text: text.to_owned(),
    };
    if let Some(bracketed) = host.strip_prefix('[') {
        return bracketed
            .strip_suffix(']')
            .ok_or_else(invalid)?
            .parse::<Ipv6Addr>()
            .map(|address| Host::Address(IpAddr::V6(address)))
            .map_err(|_| invalid());
    }
    // A host made only of digits and dots is an IPv4 address, never a name. A name such as
    // `1.2.3` is then refused, because a malformed address is not a valid name either.
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return host
            .parse::<Ipv4Addr>()
            .map(|address| Host::Address(IpAddr::V4(address)))
            .map_err(|_| invalid());
    }
    let name = host.to_ascii_lowercase();
    if is_dns_name(&name) {
        Ok(Host::Name(name))
    } else {
        Err(invalid())
    }
}

/// Whether `name` is a DNS name of LDH labels, each 1 to 63 octets, with the whole name at most 253.
fn is_dns_name(name: &str) -> bool {
    name.len() <= MAX_NAME_LEN && name.split('.').all(is_dns_label)
}

fn is_dns_label(label: &str) -> bool {
    (1..=MAX_LABEL_LEN).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}
