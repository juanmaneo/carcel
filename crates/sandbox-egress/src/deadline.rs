use crate::tunnel::set_timeouts;
use std::io;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// The end of one connection phase, such as the request head and the ClientHello. Every read
/// arms the socket timeouts with the time left, so a client that sends one byte at a time cannot
/// extend the phase past this instant.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline {
    at: Instant,
}

impl Deadline {
    /// Starts a phase that may last `timeout` from now.
    pub(crate) fn after(timeout: Duration) -> Self {
        Self {
            at: Instant::now() + timeout,
        }
    }

    /// Sets the read and write timeouts of `socket` to the time left before the deadline.
    ///
    /// Once the deadline has passed the time left is zero. The standard library rejects a zero
    /// timeout, so this call fails and the read that follows never waits.
    ///
    /// # Errors
    ///
    /// Returns the socket's error when the timeouts cannot be set, including after the deadline.
    pub(crate) fn arm(&self, socket: &UnixStream) -> io::Result<()> {
        let left = self.at.saturating_duration_since(Instant::now());
        set_timeouts(socket, Some(left))
    }
}
