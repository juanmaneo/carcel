use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

/// How long a tunnel socket may go without progress before the tunnel fails. LLM response streams
/// can pause for minutes, so a shorter limit would cut legitimate responses. The limit only frees
/// the threads and sockets of a peer that has gone silent for good, such as an upstream that stops
/// sending after the client's EOF.
pub(crate) const TUNNEL_IDLE: Duration = Duration::from_secs(15 * 60);

/// A connected stream with timeouts and a write side that can be closed through a shared reference,
/// so that both directions of a tunnel can run on separate threads.
pub(crate) trait Stream: Sync {
    /// Closes the write side, so the peer reads end of stream while the read side stays open.
    fn shutdown_write(&self) -> io::Result<()>;

    /// Sets the read timeout. `None` waits forever.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Sets the write timeout. `None` waits forever.
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

/// Sets the read and write timeouts of `stream` to `timeout`. The read call runs first, so a socket
/// that cannot take a timeout fails there. The write call takes the same value on the same socket,
/// so it cannot fail after that.
pub(crate) fn set_timeouts<S: Stream>(stream: &S, timeout: Option<Duration>) -> io::Result<()> {
    stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
}

impl Stream for TcpStream {
    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

impl Stream for UnixStream {
    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_write_timeout(self, timeout)
    }
}

/// Copies bytes in both directions between `client` and `upstream` until both directions end.
///
/// Each direction closes the write side of its peer when its input ends, so the other direction
/// can finish too. The upstream-to-client direction runs on a scoped thread; the other runs on the
/// calling thread. A direction whose socket reaches its timeout fails like any other read or write
/// error, so the caller sets the timeouts that bound how long a silent peer can hold the tunnel.
///
/// # Errors
///
/// Returns the first error of either direction. When both fail, the client-to-upstream error is
/// returned. If the thread for the upstream-to-client direction cannot start, its error is returned
/// and the other direction does not run.
pub(crate) fn tunnel<C, U>(client: &C, upstream: &U) -> io::Result<()>
where
    C: Stream,
    U: Stream,
    for<'a> &'a C: Read + Write,
    for<'a> &'a U: Read + Write,
{
    let mut downward: io::Result<()> = Ok(());
    let upward = thread::scope(|scope| {
        thread::Builder::new()
            .spawn_scoped(scope, || downward = pump(upstream, client))
            .and_then(|_| pump(client, upstream))
    });
    upward.and(downward)
}

/// Copies from `from` to `to` until `from` ends, then closes the write side of `to`.
fn pump<R, W>(from: &R, to: &W) -> io::Result<()>
where
    W: Stream,
    for<'a> &'a R: Read,
    for<'a> &'a W: Write,
{
    let mut reader = from;
    let mut writer = to;
    let copied = io::copy(&mut reader, &mut writer).map(drop);
    let closed = to.shutdown_write();
    copied.and(closed)
}
