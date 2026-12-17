#![cfg(unix)]

use sandbox_broker::Broker;
use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::Sandbox;
use sandbox_wire::{
    Client, ClientError, ConnectionError, FrameError, Listener, MAX_FRAME_BYTES, Server,
    ServerConfig, SessionStream, UnixClient, VERSION, connect_unix, read_frame, write_frame,
};
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Generous bound for anything the server should do promptly, so parallel builds cannot flake it.
const PROMPT: Duration = Duration::from_secs(10);
/// A timeout long enough that no test reaches it unless it waits on purpose.
const LONG: Duration = Duration::from_secs(60);
const BIG_FILE_BYTES: usize = 1 << 20;

struct TestDir(PathBuf);

impl TestDir {
    fn create() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock should be after the Unix epoch")
            .as_nanos();
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "carcel-wire-{}-{nanos}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("the isolated test directory should be created");
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("broker.sock")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // Cleanup is best-effort because Drop cannot report an error and this directory is test-only.
        if let Err(cleanup_error) = fs::remove_dir_all(&self.0) {
            eprintln!("could not remove temporary test directory: {cleanup_error}");
        }
    }
}

fn meta() -> Metadata {
    Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(0o600),
        acl: None,
        kind: NodeKind::File,
    }
}

fn broker() -> io::Result<Broker<FakePal>> {
    let pal = FakePal::new();
    pal.insert_file("file", b"hello")?;
    pal.insert_file("big", &vec![7; BIG_FILE_BYTES])?;
    let mut view = Sandbox::new(
        pal,
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
    )?;
    for name in ["/file", "/big"] {
        view.set_metadata(VirtualPath::parse(name)?, meta());
    }
    Ok(Broker::new(view, 4))
}

fn config(max_sessions: usize, read: Duration, write: Duration) -> ServerConfig {
    ServerConfig::new(
        NonZeroUsize::new(max_sessions).expect("the test limit should be nonzero"),
        read,
        write,
    )
    .expect("the test timeouts should be nonzero")
}

fn rw() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        ..OpenOptions::EMPTY
    }
}

type Reports = mpsc::Receiver<ConnectionError>;

fn reporter() -> (impl FnMut(ConnectionError) + Send + 'static, Reports) {
    let (sender, receiver) = mpsc::channel();
    let report = move |error| {
        sender
            .send(error)
            .expect("the test should still receive reports until the server stops");
    };
    (report, receiver)
}

/// Binds a socket in a fresh directory and serves the standard test broker on it.
fn start(config: ServerConfig) -> (TestDir, Server, Reports) {
    let dir = TestDir::create();
    let listener = UnixListener::bind(dir.socket()).expect("the test socket should bind");
    let (report, reports) = reporter();
    let server = Server::spawn(listener, config, broker, report).expect("the server should start");
    (dir, server, reports)
}

fn next_report(reports: &Reports) -> ConnectionError {
    reports
        .recv_timeout(PROMPT)
        .expect("the server should report a connection failure promptly")
}

fn client(path: &Path) -> UnixClient {
    connect_unix(path, Some(PROMPT)).expect("the client should connect")
}

/// Connects until the server admits a session; a slot may take a poll interval to free up.
fn admitted(path: &Path) -> (UnixClient, u64) {
    let deadline = Instant::now() + PROMPT;
    loop {
        let mut session = client(path);
        match session.open("/file", rw()) {
            Ok(id) => return (session, id),
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the server should admit a session once a slot is free: {error:?}"
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// The server must close the connection, not leave the client waiting for its own timeout.
fn assert_closed_by_server(result: Result<impl std::fmt::Debug, ClientError>) {
    let error = result.expect_err("the server should have closed the connection");
    let closed = match &error {
        ClientError::Closed => true,
        ClientError::Frame(FrameError::Io(source)) => matches!(
            source.kind(),
            ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof
        ),
        _ => false,
    };
    assert!(
        closed,
        "the connection should be closed by the server, not time out: {error:?}"
    );
}

/// Reads until the server closes the stream and returns what arrived first.
fn read_until_closed(stream: &mut UnixStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(PROMPT))
        .expect("the raw client should accept a read timeout");
    let mut rest = Vec::new();
    if let Err(error) = stream.read_to_end(&mut rest) {
        assert_eq!(
            error.kind(),
            ErrorKind::ConnectionReset,
            "the server should close the stream, not let the read time out"
        );
    }
    rest
}

fn assert_raw_closed(stream: &mut UnixStream) {
    assert!(
        read_until_closed(stream).is_empty(),
        "the server should close the stream without a response"
    );
}

fn assert_timed_out(error: ConnectionError) {
    assert!(
        matches!(
            error,
            ConnectionError::Session(FrameError::Io(ref source))
                if matches!(source.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
        ),
        "the session should end on a timeout: {error:?}"
    );
}

fn read_request(id: u64, len: u16) -> Vec<u8> {
    let mut frame = vec![VERSION, 2];
    frame.extend(id.to_be_bytes());
    frame.extend(len.to_be_bytes());
    frame
}

#[test]
fn zero_timeouts_are_rejected() {
    let one = NonZeroUsize::MIN;
    assert!(
        ServerConfig::new(one, Duration::ZERO, LONG).is_err(),
        "a zero read timeout should be rejected"
    );
    assert!(
        ServerConfig::new(one, LONG, Duration::ZERO).is_err(),
        "a zero write timeout should be rejected"
    );
}

#[test]
fn concurrent_clients_each_get_their_own_session() {
    const CLIENTS: usize = 4;
    let (dir, server, reports) = start(config(CLIENTS, LONG, LONG));
    let all_open = Arc::new(Barrier::new(CLIENTS));
    let workers: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let path = dir.socket();
            let barrier = Arc::clone(&all_open);
            thread::spawn(move || {
                let mut session = client(&path);
                let id = session
                    .open("/file", rw())
                    .expect("each client should open");
                barrier.wait();
                let data = session.read(id, 16).expect("each client should read");
                session.write(id, b"!").expect("each client should write");
                session.close(id).expect("each client should close");
                (id, data)
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("a client thread should not panic"))
        .collect();
    assert!(
        results
            .iter()
            .all(|(id, data)| *id == results[0].0 && data == b"hello"),
        "every session should have its own broker, handle table, and files: {results:?}"
    );
    server.shutdown().expect("the server should stop cleanly");
    assert!(
        reports.try_recv().is_err(),
        "clean sessions should not be reported"
    );
}

#[test]
fn connections_over_the_session_limit_are_closed_and_reported() {
    let (dir, server, reports) = start(config(1, LONG, LONG));
    let (mut first, id) = admitted(&dir.socket());
    assert_closed_by_server(client(&dir.socket()).open("/file", rw()));
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::SessionLimit { limit: 1 }
        ),
        "the refused connection should be reported as over the limit"
    );
    assert_eq!(
        first
            .read(id, 16)
            .expect("the admitted session should keep working"),
        b"hello"
    );
    drop(first);
    let (mut next, next_id) = admitted(&dir.socket());
    next.close(next_id)
        .expect("a new session should be admitted once the slot is free");
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn stalled_peer_is_closed_after_the_read_timeout() {
    let (dir, server, reports) = start(config(1, Duration::from_millis(200), LONG));
    let mut stalled = UnixStream::connect(dir.socket()).expect("the raw client should connect");
    assert_raw_closed(&mut stalled);
    assert_timed_out(next_report(&reports));
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn trickling_peer_cannot_stretch_a_frame_past_the_read_timeout() {
    let (dir, server, reports) = start(config(1, Duration::from_millis(300), LONG));
    let mut peer = UnixStream::connect(dir.socket()).expect("the raw client should connect");
    let declared = u32::try_from(MAX_FRAME_BYTES).expect("the frame limit should fit a u32");
    peer.write_all(&declared.to_be_bytes())
        .expect("the length prefix should be sent");
    let started = Instant::now();
    // Each byte arrives well within the read timeout, so only a whole-frame deadline ends this.
    while peer.write_all(&[0]).is_ok() {
        assert!(
            started.elapsed() < PROMPT,
            "the server should close a trickling peer at the frame deadline"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert_timed_out(next_report(&reports));
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn peer_that_stops_reading_is_closed_after_the_write_timeout() {
    let (dir, server, reports) = start(config(1, LONG, Duration::from_millis(200)));
    let stream = UnixStream::connect(dir.socket()).expect("the raw client should connect");
    let id = Client::new(&stream, &stream)
        .open("/big", OpenOptions::read_only())
        .expect("the large file should open");
    let request = read_request(id, 32 * 1024);
    // The responses far exceed the socket buffers, so the server blocks writing them.
    for _ in 0..BIG_FILE_BYTES / (32 * 1024) {
        write_frame(&mut &stream, &request).expect("the pipelined request should be sent");
    }
    assert_timed_out(next_report(&reports));
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn oversized_frame_ends_only_its_own_session() {
    let (dir, server, reports) = start(config(2, LONG, LONG));
    let (mut healthy, id) = admitted(&dir.socket());
    let mut bad = UnixStream::connect(dir.socket()).expect("the raw client should connect");
    bad.write_all(&u32::MAX.to_be_bytes())
        .expect("the oversized prefix should be sent");
    assert_raw_closed(&mut bad);
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::Session(FrameError::TooLarge)
        ),
        "the oversized frame should be reported"
    );
    assert_eq!(
        healthy
            .read(id, 16)
            .expect("the other session should keep working"),
        b"hello"
    );
    let (mut next, next_id) = admitted(&dir.socket());
    next.close(next_id)
        .expect("the server should keep admitting sessions");
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn frame_truncated_by_the_peer_ends_only_its_own_session() {
    let (dir, server, reports) = start(config(2, LONG, LONG));
    let (mut healthy, id) = admitted(&dir.socket());
    let mut bad = UnixStream::connect(dir.socket()).expect("the raw client should connect");
    bad.write_all(&10_u32.to_be_bytes())
        .and_then(|()| bad.write_all(&[VERSION, 2, 0]))
        .expect("the partial frame should be sent");
    bad.shutdown(Shutdown::Write)
        .expect("the raw client should half-close");
    assert_raw_closed(&mut bad);
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::Session(FrameError::Io(ref source))
                if source.kind() == ErrorKind::UnexpectedEof
        ),
        "a frame cut short by the peer should be reported as truncated"
    );
    assert_eq!(
        healthy
            .read(id, 16)
            .expect("the other session should keep working"),
        b"hello"
    );
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn a_handle_from_one_session_is_invalid_in_another() {
    let (dir, server, _reports) = start(config(2, LONG, LONG));
    let (mut first, first_id) = admitted(&dir.socket());
    let second_id = first
        .open("/file", rw())
        .expect("the first session should open a second handle");
    let (mut other, _) = admitted(&dir.socket());
    assert!(
        matches!(other.read(second_id, 1), Err(ClientError::Status(2))),
        "a handle number issued only to another session should be invalid"
    );
    assert!(
        matches!(other.close(second_id), Err(ClientError::Status(2))),
        "another session should not be able to close the handle"
    );
    assert_eq!(
        first
            .read(second_id, 16)
            .expect("the owning session keeps its handle"),
        b"hello"
    );
    first
        .close(first_id)
        .expect("the first handle should close");
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn malformed_request_gets_a_status_and_the_session_continues() {
    let (dir, server, _reports) = start(config(1, LONG, LONG));
    let stream = UnixStream::connect(dir.socket()).expect("the raw client should connect");
    write_frame(&mut &stream, &[VERSION, 99]).expect("the request should be sent");
    assert_eq!(
        read_frame(&mut &stream).expect("a response should arrive"),
        Some(vec![VERSION, 9]),
        "an unknown opcode should be answered with its status"
    );
    Client::new(&stream, &stream)
        .open("/file", rw())
        .expect("the session should continue after a malformed request");
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn shutdown_closes_live_sessions_and_stops_accepting() {
    let (dir, server, _reports) = start(config(1, LONG, LONG));
    let (mut live, id) = admitted(&dir.socket());
    let started = Instant::now();
    server.shutdown().expect("the server should stop cleanly");
    assert!(
        started.elapsed() < PROMPT,
        "shutdown should not wait for the session timeout"
    );
    assert_closed_by_server(live.read(id, 16));
    let refused = connect_unix(dir.socket(), Some(PROMPT)).expect_err("nothing should accept");
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn dropping_the_server_stops_it() {
    let (dir, server, _reports) = start(config(1, LONG, LONG));
    drop(server);
    let refused = connect_unix(dir.socket(), Some(PROMPT)).expect_err("nothing should accept");
    assert_eq!(
        refused.kind(),
        ErrorKind::ConnectionRefused,
        "a dropped server should no longer accept"
    );
}

#[test]
fn factory_failure_closes_the_connection_and_is_reported() {
    let dir = TestDir::create();
    let listener = UnixListener::bind(dir.socket()).expect("the test socket should bind");
    let (report, reports) = reporter();
    let server = Server::spawn(
        listener,
        config(1, LONG, LONG),
        || -> io::Result<Broker<FakePal>> {
            Err(io::Error::new(ErrorKind::PermissionDenied, "no policy"))
        },
        report,
    )
    .expect("the server should start");
    assert_closed_by_server(client(&dir.socket()).open("/file", rw()));
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::Factory(ref source) if source.kind() == ErrorKind::PermissionDenied
        ),
        "the factory error should be reported with its cause"
    );
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn panicking_session_is_reported_and_the_server_keeps_serving() {
    let dir = TestDir::create();
    let listener = UnixListener::bind(dir.socket()).expect("the test socket should bind");
    let (report, reports) = reporter();
    let calls = AtomicUsize::new(0);
    let server = Server::spawn(
        listener,
        config(1, LONG, LONG),
        move || {
            assert!(
                calls.fetch_add(1, Ordering::SeqCst) > 0,
                "deliberate panic in the first session factory call"
            );
            broker()
        },
        report,
    )
    .expect("the server should start");
    assert_closed_by_server(client(&dir.socket()).open("/file", rw()));
    assert!(
        matches!(next_report(&reports), ConnectionError::Panicked),
        "the panicked session should be reported"
    );
    let (mut next, id) = admitted(&dir.socket());
    next.close(id)
        .expect("the server should keep serving after a session panic");
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn connect_unix_reports_a_missing_socket() {
    let dir = TestDir::create();
    let error = connect_unix(dir.socket(), None).expect_err("there is no socket to connect to");
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn connect_unix_rejects_a_zero_timeout() {
    let dir = TestDir::create();
    let _listener = UnixListener::bind(dir.socket()).expect("the test socket should bind");
    let error = connect_unix(dir.socket(), Some(Duration::ZERO))
        .expect_err("a zero timeout should be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[cfg(target_os = "linux")]
mod peer_credentials {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn own_uid(dir: &TestDir) -> u32 {
        fs::metadata(&dir.0)
            .expect("the test directory should have metadata")
            .uid()
    }

    #[test]
    fn peer_with_the_allowed_uid_is_served() {
        let dir = TestDir::create();
        let uid = own_uid(&dir);
        let listener = UnixListener::bind(dir.socket()).expect("the test socket should bind");
        let (report, _reports) = reporter();
        let server = Server::spawn(
            listener,
            config(1, LONG, LONG).with_peer_uid(uid),
            broker,
            report,
        )
        .expect("the server should start");
        let (mut session, id) = admitted(&dir.socket());
        session
            .close(id)
            .expect("the allowed peer should be served");
        server.shutdown().expect("the server should stop cleanly");
    }

    #[test]
    fn peer_with_another_uid_is_closed_and_reported() {
        let dir = TestDir::create();
        let uid = own_uid(&dir);
        let other = uid.wrapping_add(1);
        let listener = UnixListener::bind(dir.socket()).expect("the test socket should bind");
        let (report, reports) = reporter();
        let server = Server::spawn(
            listener,
            config(1, LONG, LONG).with_peer_uid(other),
            broker,
            report,
        )
        .expect("the server should start");
        assert_closed_by_server(client(&dir.socket()).open("/file", rw()));
        assert!(
            matches!(
                next_report(&reports),
                ConnectionError::PeerUid { expected, actual } if expected == other && actual == uid
            ),
            "the rejected peer should be reported with both user IDs"
        );
        server.shutdown().expect("the server should stop cleanly");
    }
}

/// Failures a [`FakeStream`] injects.
#[derive(Clone, Copy, Default)]
struct Faults {
    peer_uid: bool,
    read_timeout: bool,
    write_timeout: bool,
    write: bool,
    flush: bool,
    read_delay: Duration,
    prefix_write_delay: Duration,
    body_write_delay: Duration,
}

/// The server half of a socket pair, with injected failures.
struct FakeStream {
    inner: UnixStream,
    faults: Faults,
}

fn injected() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, "injected failure")
}

impl SessionStream for FakeStream {
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        if self.faults.read_timeout {
            Err(injected())
        } else {
            self.inner.set_read_timeout(Some(timeout))
        }
    }

    fn set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        if self.faults.write_timeout {
            Err(injected())
        } else {
            self.inner.set_write_timeout(Some(timeout))
        }
    }

    fn peer_uid(&self) -> io::Result<u32> {
        if self.faults.peer_uid {
            Err(injected())
        } else {
            Ok(0)
        }
    }

    fn shut_down(&self) -> io::Result<()> {
        self.inner.shutdown(Shutdown::Both)
    }
}

impl Read for &FakeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = (&self.inner).read(buf)?;
        // Model a thread resuming after its deadline with bytes already available.
        thread::sleep(self.faults.read_delay);
        Ok(count)
    }
}

impl Write for &FakeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.faults.write {
            Err(injected())
        } else {
            let count = (&self.inner).write(buf)?;
            thread::sleep(if buf.len() == 4 {
                self.faults.prefix_write_delay
            } else {
                self.faults.body_write_delay
            });
            Ok(count)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.faults.flush {
            Err(injected())
        } else {
            Ok(())
        }
    }
}

/// Yields queued accept results, and `WouldBlock` when the queue is empty.
struct FakeListener {
    queue: Mutex<mpsc::Receiver<io::Result<FakeStream>>>,
    nonblocking_fails: bool,
}

impl Listener for FakeListener {
    type Stream = FakeStream;

    fn make_nonblocking(&self) -> io::Result<()> {
        if self.nonblocking_fails {
            Err(injected())
        } else {
            Ok(())
        }
    }

    fn accept_stream(&self) -> io::Result<FakeStream> {
        self.queue
            .lock()
            .expect("the fake listener lock should not be poisoned")
            .try_recv()
            .unwrap_or_else(|_| Err(ErrorKind::WouldBlock.into()))
    }
}

fn fake_listener() -> (FakeListener, mpsc::Sender<io::Result<FakeStream>>) {
    let (sender, receiver) = mpsc::channel();
    let listener = FakeListener {
        queue: Mutex::new(receiver),
        nonblocking_fails: false,
    };
    (listener, sender)
}

/// Queues a fake connection and returns the client end of its socket pair.
fn fake_connection(queue: &mpsc::Sender<io::Result<FakeStream>>, faults: Faults) -> UnixStream {
    let (near, far) = UnixStream::pair().expect("a socket pair should be created");
    near.set_read_timeout(Some(PROMPT))
        .expect("the client end should accept a read timeout");
    queue
        .send(Ok(FakeStream { inner: far, faults }))
        .expect("the fake listener should be queued");
    near
}

fn spawn_fake(listener: FakeListener, config: ServerConfig) -> (Server, Reports) {
    let (report, reports) = reporter();
    let server = Server::spawn(listener, config, broker, report).expect("the server should start");
    (server, reports)
}

#[test]
fn listener_that_cannot_become_nonblocking_fails_to_start() {
    let (mut listener, _queue) = fake_listener();
    listener.nonblocking_fails = true;
    let (report, _reports) = reporter();
    let error = Server::spawn(listener, config(1, LONG, LONG), broker, report)
        .expect_err("the server should not start");
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
}

#[test]
fn accept_failure_is_reported_and_accepting_continues() {
    let (listener, queue) = fake_listener();
    queue
        .send(Err(ErrorKind::ConnectionAborted.into()))
        .expect("the accept failure should be queued");
    let near = fake_connection(&queue, Faults::default());
    let (server, reports) = spawn_fake(listener, config(1, LONG, LONG));
    Client::new(&near, &near)
        .open("/file", rw())
        .expect("the connection after a failed accept should be served");
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::Accept(ref source) if source.kind() == ErrorKind::ConnectionAborted
        ),
        "the accept failure should be reported with its cause"
    );
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn unreadable_peer_credentials_close_the_connection() {
    let (listener, queue) = fake_listener();
    let mut near = fake_connection(
        &queue,
        Faults {
            peer_uid: true,
            ..Faults::default()
        },
    );
    let (server, reports) = spawn_fake(listener, config(1, LONG, LONG).with_peer_uid(0));
    assert_raw_closed(&mut near);
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::PeerCredentials(ref source) if source.kind() == ErrorKind::BrokenPipe
        ),
        "the credential failure should be reported with its cause"
    );
    server.shutdown().expect("the server should stop cleanly");
}

fn assert_response_failure_ends_the_session(faults: Faults) {
    let (listener, queue) = fake_listener();
    let mut near = fake_connection(&queue, faults);
    let (server, reports) = spawn_fake(listener, config(1, LONG, LONG));
    write_frame(&mut near, &read_request(0, 1)).expect("the request should be sent");
    // A failed flush comes after the response bytes, so only the close is checked.
    read_until_closed(&mut near);
    assert!(
        matches!(
            next_report(&reports),
            ConnectionError::Session(FrameError::Io(ref source)) if source.kind() == ErrorKind::BrokenPipe
        ),
        "the response failure should end the session and be reported"
    );
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn response_write_failure_ends_the_session() {
    assert_response_failure_ends_the_session(Faults {
        write: true,
        ..Faults::default()
    });
}

#[test]
fn read_timeout_configuration_failure_ends_the_session() {
    assert_response_failure_ends_the_session(Faults {
        read_timeout: true,
        ..Faults::default()
    });
}

#[test]
fn write_timeout_configuration_failure_ends_the_session() {
    assert_response_failure_ends_the_session(Faults {
        write_timeout: true,
        ..Faults::default()
    });
}

#[test]
fn expired_read_deadline_does_not_consume_a_buffered_body() {
    let (listener, queue) = fake_listener();
    let mut near = fake_connection(
        &queue,
        Faults {
            read_delay: Duration::from_millis(400),
            ..Faults::default()
        },
    );
    write_frame(&mut near, &read_request(0, 1)).expect("the whole request should be buffered");
    let (server, reports) = spawn_fake(listener, config(1, Duration::from_millis(200), LONG));
    assert_raw_closed(&mut near);
    assert_timed_out(next_report(&reports));
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn expired_write_deadline_does_not_write_the_body() {
    let (listener, queue) = fake_listener();
    let mut near = fake_connection(
        &queue,
        Faults {
            prefix_write_delay: Duration::from_millis(400),
            ..Faults::default()
        },
    );
    let (server, reports) = spawn_fake(listener, config(1, LONG, Duration::from_millis(200)));
    write_frame(&mut near, &read_request(0, 1)).expect("the request should be sent");
    assert_eq!(
        read_until_closed(&mut near),
        2_u32.to_be_bytes(),
        "only the prefix should be written before the deadline expires"
    );
    assert_timed_out(next_report(&reports));
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn expired_write_deadline_does_not_flush() {
    let (listener, queue) = fake_listener();
    let mut near = fake_connection(
        &queue,
        Faults {
            body_write_delay: Duration::from_millis(400),
            flush: true,
            ..Faults::default()
        },
    );
    let (server, reports) = spawn_fake(listener, config(1, LONG, Duration::from_millis(200)));
    write_frame(&mut near, &read_request(0, 1)).expect("the request should be sent");
    read_until_closed(&mut near);
    assert_timed_out(next_report(&reports));
    server.shutdown().expect("the server should stop cleanly");
}

#[test]
fn response_flush_failure_ends_the_session() {
    assert_response_failure_ends_the_session(Faults {
        flush: true,
        ..Faults::default()
    });
}

#[test]
fn panicking_report_callback_joins_live_sessions() {
    let (listener, queue) = fake_listener();
    let mut near = fake_connection(&queue, Faults::default());
    let factory_token = Arc::new(());
    let factory_lifetime = Arc::downgrade(&factory_token);
    let (reported, was_reported) = mpsc::channel();
    let server = Server::spawn(
        listener,
        config(1, LONG, LONG),
        move || {
            assert_eq!(
                Arc::strong_count(&factory_token),
                1,
                "only the factory should own the lifetime token"
            );
            broker()
        },
        move |_error| {
            reported
                .send(())
                .expect("the test should wait for the report");
            panic!("deliberate panic with a live session");
        },
    )
    .expect("the server should start");
    Client::new(&near, &near)
        .open("/file", rw())
        .expect("the live session should be admitted before the callback panics");
    queue
        .send(Err(ErrorKind::ConnectionAborted.into()))
        .expect("the accept failure should be queued");
    was_reported
        .recv_timeout(PROMPT)
        .expect("the accept failure should be reported");
    assert!(
        server.shutdown().is_err(),
        "the callback panic should be returned"
    );
    let joined = factory_lifetime.upgrade().is_none();
    // Close the client before asserting, so a regression cannot leave a detached session blocked.
    near.shutdown(Shutdown::Write)
        .expect("the client should half-close");
    assert_raw_closed(&mut near);
    assert!(
        joined,
        "shutdown should join every session even when the callback panics"
    );
}

#[test]
fn panicking_report_callback_fails_shutdown() {
    let (listener, queue) = fake_listener();
    queue
        .send(Err(ErrorKind::ConnectionAborted.into()))
        .expect("the accept failure should be queued");
    let (reported, was_reported) = mpsc::channel();
    let server = Server::spawn(listener, config(1, LONG, LONG), broker, move |_error| {
        reported
            .send(())
            .expect("the test should wait for the report");
        panic!("deliberate panic in the report callback");
    })
    .expect("the server should start");
    was_reported
        .recv_timeout(PROMPT)
        .expect("the accept failure should be reported");
    assert!(
        server.shutdown().is_err(),
        "shutdown should report the panicked accept thread"
    );
}
