//! Network and timing policies checked before an operation reaches the PAL.

use std::{collections::BTreeSet, io, net::SocketAddr, time::Duration};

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
