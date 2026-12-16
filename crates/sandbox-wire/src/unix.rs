//! Unix-domain-socket transport: [`Listener`] and [`SessionStream`] for the standard library
//! socket types, and a client constructor.

use crate::Client;
use crate::server::{Listener, SessionStream};
use std::io;
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

/// A [`Client`] over a connected Unix stream.
pub type UnixClient = Client<UnixStream, UnixStream>;

/// Connects to the Unix socket at `path` and returns a client speaking the frame protocol.
///
/// `timeout` limits each read and write on the socket; `None` waits forever.
///
/// # Errors
/// The socket's error when the connection fails or the stream cannot be configured;
/// [`io::ErrorKind::InvalidInput`] for a zero `timeout`.
pub fn connect_unix(path: impl AsRef<Path>, timeout: Option<Duration>) -> io::Result<UnixClient> {
    UnixStream::connect(path).and_then(|stream| {
        stream
            .set_read_timeout(timeout)
            .and_then(|()| stream.set_write_timeout(timeout))
            .and_then(|()| stream.try_clone())
            .map(|reader| Client::new(reader, stream))
    })
}

impl Listener for UnixListener {
    type Stream = UnixStream;

    fn make_nonblocking(&self) -> io::Result<()> {
        self.set_nonblocking(true)
    }

    /// Some platforms let an accepted socket inherit the listener's nonblocking mode, so the
    /// stream is switched back to blocking mode, where its timeouts apply.
    fn accept_stream(&self) -> io::Result<UnixStream> {
        self.accept()
            .and_then(|(stream, _)| stream.set_nonblocking(false).map(|()| stream))
    }
}

impl SessionStream for UnixStream {
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        Self::set_read_timeout(self, Some(timeout))
    }

    fn set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        Self::set_write_timeout(self, Some(timeout))
    }

    #[cfg(target_os = "linux")]
    fn peer_uid(&self) -> io::Result<u32> {
        rustix::net::sockopt::socket_peercred(self)
            .map(|credentials| credentials.uid.as_raw())
            .map_err(io::Error::from)
    }

    /// `SO_PEERCRED` is Linux-only, so the check fails closed elsewhere.
    #[cfg(not(target_os = "linux"))]
    fn peer_uid(&self) -> io::Result<u32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credentials are only read on Linux",
        ))
    }

    fn shut_down(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Both)
    }
}
