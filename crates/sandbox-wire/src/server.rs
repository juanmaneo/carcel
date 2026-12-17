//! Concurrent session server over any [`Listener`]; the counterpart of [`crate::connect_unix`].
//!
//! The accept loop runs on its own thread, polls a nonblocking listener, and starts one thread per
//! admitted connection. Each session builds its own [`Broker`] through a caller-supplied factory,
//! so policy stays with the caller.

use crate::{FrameError, handle_frame, read_frame, write_frame};
use sandbox_broker::Broker;
use sandbox_pal::Pal;
use std::io::{self, ErrorKind, Read, Write};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How long the accept loop sleeps when no connection is pending. It bounds how long
/// [`Server::shutdown`] waits for the loop to notice the stop request.
const ACCEPT_POLL: Duration = Duration::from_millis(20);

/// How long the accept loop waits after a failed accept. A failure is usually descriptor
/// exhaustion, which clears only once sessions end, so retrying at once would spin.
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// A session timeout of zero was requested.
#[derive(Debug, thiserror::Error)]
#[error("session timeouts must be greater than zero")]
pub struct ZeroTimeout;

/// Limits applied to every session of a [`Server`].
#[derive(Clone, Copy, Debug)]
pub struct ServerConfig {
    max_sessions: NonZeroUsize,
    read_timeout: Duration,
    write_timeout: Duration,
    peer_uid: Option<u32>,
}

impl ServerConfig {
    /// Allows at most `max_sessions` concurrent sessions.
    ///
    /// `read_timeout` bounds how long the server waits for each complete request, counted from the
    /// start of the session or the end of the previous response, so it is also the idle timeout.
    /// `write_timeout` bounds how long writing and flushing each complete response may take. Both
    /// are deadlines for the whole frame, so a peer that trickles bytes cannot stretch a frame
    /// past them.
    ///
    /// # Errors
    /// [`ZeroTimeout`] when either timeout is zero.
    pub fn new(
        max_sessions: NonZeroUsize,
        read_timeout: Duration,
        write_timeout: Duration,
    ) -> Result<Self, ZeroTimeout> {
        if read_timeout.is_zero() || write_timeout.is_zero() {
            return Err(ZeroTimeout);
        }
        Ok(Self {
            max_sessions,
            read_timeout,
            write_timeout,
            peer_uid: None,
        })
    }

    /// Admits only peers whose credentials report user ID `uid`; others are closed at once.
    ///
    /// The check uses [`SessionStream::peer_uid`]. For Unix sockets that reads `SO_PEERCRED`,
    /// which is available only on Linux; elsewhere every peer fails the check.
    #[must_use]
    pub const fn with_peer_uid(mut self, uid: u32) -> Self {
        self.peer_uid = Some(uid);
        self
    }
}

/// A listening socket that yields [`SessionStream`]s.
pub trait Listener: Send + 'static {
    /// Stream of one accepted connection.
    type Stream: SessionStream;

    /// Puts the listener in nonblocking mode. [`Server::spawn`] calls it once, before the accept
    /// loop starts.
    ///
    /// # Errors
    /// The socket's error when the mode cannot be changed.
    fn make_nonblocking(&self) -> io::Result<()>;

    /// Accepts one pending connection without waiting. The stream must be in blocking mode.
    ///
    /// # Errors
    /// [`ErrorKind::WouldBlock`] when no connection is pending. Any other error is reported as
    /// [`ConnectionError::Accept`] and retried after a short delay.
    fn accept_stream(&self) -> io::Result<Self::Stream>;
}

/// A connected stream that carries one session.
///
/// Reads and writes go through shared references (`&Self: Read + Write`), so the server can shut
/// the stream down while its session is blocked on it.
pub trait SessionStream: Send + Sync + 'static {
    /// Limits how long each following read may block.
    ///
    /// # Errors
    /// The socket's error when the timeout cannot be set.
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()>;

    /// Limits how long each following write or flush may block.
    ///
    /// # Errors
    /// The socket's error when the timeout cannot be set.
    fn set_write_timeout(&self, timeout: Duration) -> io::Result<()>;

    /// Returns the user ID of the connected peer.
    ///
    /// # Errors
    /// The socket's error when the peer credentials cannot be read.
    fn peer_uid(&self) -> io::Result<u32>;

    /// Shuts down both directions, so a blocked read or write returns.
    ///
    /// # Errors
    /// The socket's error when it cannot be shut down.
    fn shut_down(&self) -> io::Result<()>;
}

/// A failure confined to one accept attempt or one connection; the server keeps running.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectionError {
    /// Accepting a connection failed.
    #[error("accept failed")]
    Accept(#[source] io::Error),
    /// The peer credentials of a connection could not be read, so it was closed.
    #[error("peer credentials could not be read")]
    PeerCredentials(#[source] io::Error),
    /// The peer runs as another user, so the connection was closed.
    #[error("peer uid {actual} is not the allowed uid {expected}")]
    PeerUid {
        /// The user ID the server admits.
        expected: u32,
        /// The user ID the peer reported.
        actual: u32,
    },
    /// Every session slot was busy, so the connection was closed.
    #[error("session limit of {limit} reached")]
    SessionLimit {
        /// The configured maximum number of concurrent sessions.
        limit: usize,
    },
    /// The session thread could not be started, so the connection was closed.
    #[error("session thread could not start")]
    Spawn(#[source] io::Error),
    /// The session factory failed, so the connection was closed.
    #[error("session broker could not be created")]
    Factory(#[source] io::Error),
    /// The session ended on a framing, stream, or timeout failure.
    #[error("session ended on a transport failure")]
    Session(#[source] FrameError),
    /// The session thread panicked, for example inside the session factory.
    #[error("session thread panicked")]
    Panicked,
}

/// The accept thread panicked, which happens when the report callback panics.
#[derive(Debug, thiserror::Error)]
#[error("server accept thread panicked")]
pub struct ServerPanicked;

/// A running server. Dropping it stops the server like [`Server::shutdown`] and ignores the result.
#[derive(Debug)]
pub struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Starts serving `listener` on a new accept thread.
    ///
    /// For each admitted connection, a new session thread calls `factory` and serves the protocol
    /// over the stream until the peer closes it, a frame or stream failure occurs, or a timeout
    /// expires. Connections from a peer that fails the configured uid check, or that arrive while
    /// every session slot is busy, are closed at once.
    ///
    /// Every [`ConnectionError`] goes to `report`, which runs on the accept thread; a slow
    /// callback delays accepting. Session failures are reported once the accept loop notices that
    /// the session has ended, within one poll interval. Clean session ends are not reported.
    /// A panicking callback stops the server, shutting down and joining all session threads
    /// before [`Server::shutdown`] returns [`ServerPanicked`].
    ///
    /// # Errors
    /// The listener's error when it cannot be made nonblocking, or the error from starting the
    /// accept thread.
    pub fn spawn<L, P, F, R>(
        listener: L,
        config: ServerConfig,
        factory: F,
        report: R,
    ) -> io::Result<Self>
    where
        L: Listener,
        for<'a> &'a L::Stream: Read + Write,
        P: Pal,
        F: Fn() -> io::Result<Broker<P>> + Send + Sync + 'static,
        R: FnMut(ConnectionError) + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        listener
            .make_nonblocking()
            .and_then(|()| {
                thread::Builder::new()
                    .name("sandbox-wire-accept".to_owned())
                    .spawn(move || accept_loop(&listener, config, factory, report, &stop_flag))
            })
            .map(|thread| Self {
                stop,
                thread: Some(thread),
            })
    }

    /// Stops accepting, shuts down every live session stream, and waits for all threads.
    ///
    /// Caller-provided factories, broker operations, and report callbacks are waited for, not
    /// interrupted. The failures of sessions that end during shutdown still go to the report
    /// callback, unless it panics.
    ///
    /// # Errors
    /// [`ServerPanicked`] when the accept thread panicked.
    pub fn shutdown(mut self) -> Result<(), ServerPanicked> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<(), ServerPanicked> {
        self.stop.store(true, Ordering::Release);
        self.thread
            .take()
            .map_or(Ok(()), |thread| thread.join().map_err(|_| ServerPanicked))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Best-effort: drop cannot return the panic, and `shutdown` is the path that reports it.
        let _ = self.stop_and_join();
    }
}

struct Session<S> {
    /// Weak, so the stream closes as soon as its session thread ends.
    stream: Weak<S>,
    thread: JoinHandle<Result<(), ConnectionError>>,
}

/// Owns session threads even when the listener or report callback unwinds the accept loop.
struct SessionThreads<S: SessionStream>(Vec<Session<S>>);

impl<S: SessionStream> SessionThreads<S> {
    fn shut_down(&self) {
        for session in &self.0 {
            if let Some(stream) = session.stream.upgrade() {
                // Best-effort: a stream that cannot be shut down still closes when its session
                // times out, and joining waits for that.
                let _ = stream.shut_down();
            }
        }
    }
}

impl<S: SessionStream> Drop for SessionThreads<S> {
    fn drop(&mut self) {
        self.shut_down();
        for session in self.0.drain(..) {
            // Best-effort cleanup during unwinding: the accept-thread panic is returned by
            // `Server::shutdown`, and calling the report callback again could panic again.
            let _ = session.thread.join();
        }
    }
}

fn accept_loop<L, P, F, R>(
    listener: &L,
    config: ServerConfig,
    factory: F,
    mut report: R,
    stop: &AtomicBool,
) where
    L: Listener,
    for<'a> &'a L::Stream: Read + Write,
    P: Pal,
    F: Fn() -> io::Result<Broker<P>> + Send + Sync + 'static,
    R: FnMut(ConnectionError),
{
    let factory = Arc::new(factory);
    let mut sessions = SessionThreads(Vec::new());
    while !stop.load(Ordering::Acquire) {
        reap(&mut sessions.0, &mut report, |session| {
            session.thread.is_finished()
        });
        match listener.accept_stream() {
            Ok(stream) => {
                if let Err(error) = admit(stream, &config, &factory, &mut sessions.0) {
                    report(error);
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(error) => {
                report(ConnectionError::Accept(error));
                thread::sleep(RETRY_DELAY);
            }
        }
    }
    sessions.shut_down();
    reap(&mut sessions.0, &mut report, |_| true);
}

fn admit<S, P, F>(
    stream: S,
    config: &ServerConfig,
    factory: &Arc<F>,
    sessions: &mut Vec<Session<S>>,
) -> Result<(), ConnectionError>
where
    S: SessionStream,
    for<'a> &'a S: Read + Write,
    P: Pal,
    F: Fn() -> io::Result<Broker<P>> + Send + Sync + 'static,
{
    check_peer(&stream, config.peer_uid)?;
    let limit = config.max_sessions.get();
    if sessions.len() >= limit {
        return Err(ConnectionError::SessionLimit { limit });
    }
    let shared = Arc::new(stream);
    let weak = Arc::downgrade(&shared);
    let session_factory = Arc::clone(factory);
    let session_config = *config;
    thread::Builder::new()
        .name("sandbox-wire-session".to_owned())
        .spawn(move || run_session(&*session_factory, &*shared, &session_config))
        .map(|thread| {
            sessions.push(Session {
                stream: weak,
                thread,
            });
        })
        .map_err(ConnectionError::Spawn)
}

fn check_peer<S: SessionStream>(stream: &S, allowed: Option<u32>) -> Result<(), ConnectionError> {
    let Some(expected) = allowed else {
        return Ok(());
    };
    let actual = stream
        .peer_uid()
        .map_err(ConnectionError::PeerCredentials)?;
    if actual == expected {
        Ok(())
    } else {
        Err(ConnectionError::PeerUid { expected, actual })
    }
}

/// Joins and reports every session for which `finished` holds.
fn reap<S>(
    sessions: &mut Vec<Session<S>>,
    report: &mut impl FnMut(ConnectionError),
    finished: impl Fn(&Session<S>) -> bool,
) {
    for session in sessions.extract_if(.., |session| finished(session)) {
        match session.thread.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => report(error),
            Err(_) => report(ConnectionError::Panicked),
        }
    }
}

fn run_session<P, S, F>(
    factory: &F,
    stream: &S,
    config: &ServerConfig,
) -> Result<(), ConnectionError>
where
    P: Pal,
    S: SessionStream,
    for<'a> &'a S: Read + Write,
    F: Fn() -> io::Result<Broker<P>>,
{
    let broker = factory().map_err(ConnectionError::Factory)?;
    serve_stream(broker, stream, config).map_err(ConnectionError::Session)
}

fn serve_stream<P, S>(
    mut broker: Broker<P>,
    stream: &S,
    config: &ServerConfig,
) -> Result<(), FrameError>
where
    P: Pal,
    S: SessionStream,
    for<'a> &'a S: Read + Write,
{
    while let Some(request) = read_frame(&mut Deadline::after(stream, config.read_timeout))? {
        let response = handle_frame(&mut broker, &request);
        let mut writer = Deadline::after(stream, config.write_timeout);
        write_frame(&mut writer, &response)?;
        writer.flush()?;
    }
    Ok(())
}

/// One frame's time budget. Every read, write, or flush checks the deadline and arms the stream
/// timeout with the time left; an expired deadline fails even if I/O could succeed immediately.
struct Deadline<'a, S> {
    stream: &'a S,
    started: Instant,
    timeout: Duration,
}

impl<'a, S> Deadline<'a, S> {
    fn after(stream: &'a S, timeout: Duration) -> Self {
        Self {
            stream,
            started: Instant::now(),
            timeout,
        }
    }

    fn left(&self) -> io::Result<Duration> {
        self.timeout
            .checked_sub(self.started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "session frame deadline elapsed"))
    }
}

impl<S> Read for Deadline<'_, S>
where
    S: SessionStream,
    for<'a> &'a S: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(self.left()?)
            .and_then(|()| Read::read(&mut self.stream, buf))
    }
}

impl<S> Write for Deadline<'_, S>
where
    S: SessionStream,
    for<'a> &'a S: Write,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(self.left()?)
            .and_then(|()| Write::write(&mut self.stream, buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream
            .set_write_timeout(self.left()?)
            .and_then(|()| Write::flush(&mut self.stream))
    }
}
