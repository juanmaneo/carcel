//! Network, timing, clock, and hostname policies checked before an operation reaches the PAL.

use std::{
    collections::BTreeSet,
    io,
    net::SocketAddr,
    time::{Duration, SystemTime},
};

/// A policy denial. Converts into an [`io::Error`] whose source is this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The destination address is not on the network allowlist.
    #[error("network connection denied")]
    NetworkDenied,
    /// The requested sleep is longer than the configured limit.
    #[error("sleep exceeds the configured limit")]
    SleepTooLong,
}

impl From<PolicyError> for io::Error {
    fn from(error: PolicyError) -> Self {
        io::Error::new(io::ErrorKind::PermissionDenied, error)
    }
}

/// Exact `(address, port)` allowlist. An empty policy denies every connection.
#[derive(Clone, Debug, Default)]
pub struct NetworkPolicy {
    allowed: BTreeSet<SocketAddr>,
}

impl NetworkPolicy {
    /// Adds one destination to the allowlist.
    #[must_use]
    pub fn allow(mut self, addr: SocketAddr) -> Self {
        self.allowed.insert(addr);
        self
    }

    /// Checks whether a connection to `addr` is permitted.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::NetworkDenied`] unless `addr` exactly matches an allowed entry,
    /// including its port and address family.
    pub fn check_connect(&self, addr: SocketAddr) -> Result<(), PolicyError> {
        if self.allowed.contains(&addr) {
            Ok(())
        } else {
            Err(PolicyError::NetworkDenied)
        }
    }
}

/// Upper bound on a single sleep requested by the guest.
#[derive(Clone, Copy, Debug)]
pub struct SleepPolicy {
    max: Duration,
}

impl SleepPolicy {
    /// Creates a policy that permits sleeps up to and including `max`.
    #[must_use]
    pub const fn new(max: Duration) -> Self {
        Self { max }
    }

    /// Checks whether a sleep of `duration` is permitted.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::SleepTooLong`] when `duration` exceeds the configured maximum.
    pub fn check_sleep(&self, duration: Duration) -> Result<(), PolicyError> {
        if duration <= self.max {
            Ok(())
        } else {
            Err(PolicyError::SleepTooLong)
        }
    }
}

/// The wall-clock time the guest observes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WallClock {
    /// The guest sees the host's wall-clock time.
    #[default]
    Host,
    /// The guest always sees this fixed time.
    Fixed(SystemTime),
}

/// Virtualized wall clock for the guest. Defaults to the host clock.
///
/// Only wall time is virtualized. Monotonic time stays host-driven because freezing it would stall
/// the sleeps and timeouts the guest relies on to make progress.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClockPolicy {
    wall: WallClock,
}

impl ClockPolicy {
    /// Creates a policy that exposes `wall` as the guest's wall-clock time.
    #[must_use]
    pub const fn new(wall: WallClock) -> Self {
        Self { wall }
    }

    /// Creates the default policy, which exposes the host's wall-clock time.
    #[must_use]
    pub const fn host() -> Self {
        Self::new(WallClock::Host)
    }

    /// Returns the wall-clock time the guest observes, given the host's current wall-clock time.
    #[must_use]
    pub const fn wall_time(&self, host_now: SystemTime) -> SystemTime {
        match self.wall {
            WallClock::Host => host_now,
            WallClock::Fixed(fixed) => fixed,
        }
    }
}

const MAX_HOSTNAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// A reason a string is not a valid RFC 1123 hostname.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HostnameError {
    /// The name is empty.
    #[error("hostname is empty")]
    Empty,
    /// The name is longer than 253 bytes.
    #[error("hostname is longer than 253 bytes")]
    TooLong,
    /// The name contains a non-ASCII byte.
    #[error("hostname contains non-ASCII characters")]
    NonAscii,
    /// A label is empty, which covers leading, trailing, and doubled dots.
    #[error("hostname has an empty label")]
    EmptyLabel,
    /// A label is longer than 63 bytes.
    #[error("hostname label is longer than 63 bytes")]
    LabelTooLong,
    /// A label starts with a hyphen.
    #[error("hostname label starts with a hyphen")]
    LeadingHyphen,
    /// A label ends with a hyphen.
    #[error("hostname label ends with a hyphen")]
    TrailingHyphen,
    /// A label contains a byte other than an ASCII letter, digit, or hyphen.
    #[error("hostname label contains a character other than a letter, digit, or hyphen")]
    InvalidCharacter,
}

/// A validated RFC 1123 hostname: 1 to 253 bytes of dot-separated labels, each 1 to 63 ASCII
/// letters, digits, or hyphens, without a leading or trailing hyphen. Case is preserved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hostname(String);

impl Hostname {
    /// Validates `name` and wraps it as a hostname.
    ///
    /// # Errors
    ///
    /// Returns the first [`HostnameError`] rule that `name` breaks.
    pub fn new(name: &str) -> Result<Self, HostnameError> {
        if name.is_empty() {
            return Err(HostnameError::Empty);
        }
        if name.len() > MAX_HOSTNAME_LEN {
            return Err(HostnameError::TooLong);
        }
        if !name.is_ascii() {
            return Err(HostnameError::NonAscii);
        }
        name.split('.').try_for_each(validate_label)?;
        Ok(Self(name.to_owned()))
    }

    /// Returns the hostname as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_label(label: &str) -> Result<(), HostnameError> {
    if label.is_empty() {
        Err(HostnameError::EmptyLabel)
    } else if label.len() > MAX_LABEL_LEN {
        Err(HostnameError::LabelTooLong)
    } else if label.starts_with('-') {
        Err(HostnameError::LeadingHyphen)
    } else if label.ends_with('-') {
        Err(HostnameError::TrailingHyphen)
    } else if !label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        Err(HostnameError::InvalidCharacter)
    } else {
        Ok(())
    }
}

/// The hostname the guest sees.
///
/// The host's hostname is never read, because that would leak the host's identity into the guest.
/// The default is `sandbox`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostnamePolicy {
    hostname: Hostname,
}

impl Default for HostnamePolicy {
    fn default() -> Self {
        // `sandbox` satisfies every rule in `Hostname::new`, so it is built directly rather than
        // unwrapping a fallible constructor.
        Self {
            hostname: Hostname(String::from("sandbox")),
        }
    }
}

impl HostnamePolicy {
    /// Creates a policy that exposes `hostname` to the guest.
    #[must_use]
    pub fn new(hostname: Hostname) -> Self {
        Self { hostname }
    }

    /// Returns the hostname the guest sees.
    #[must_use]
    pub fn hostname(&self) -> &Hostname {
        &self.hostname
    }
}
