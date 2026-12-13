#![cfg(target_os = "linux")]

use std::{
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::{
        fd::OwnedFd,
        unix::{
            ffi::OsStringExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

struct Fixture {
    path: PathBuf,
}

impl Fixture {
    fn new() -> io::Result<Self> {
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|source| io::Error::new(io::ErrorKind::InvalidData, source))?
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "carcel-egress-command-test-{}-{timestamp}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn socket(&self) -> PathBuf {
        self.path.join("relay.sock")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Best-effort cleanup: temporary command fixtures must not mask the test result.
        drop(fs::remove_dir_all(&self.path));
    }
}

fn command(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(arguments)
        .output()
        .expect("the carcel binary should start")
}

fn limited_command(limit: u64, arguments: &[&str]) -> Command {
    let limit = limit.to_string();
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "ulimit -n \"$1\"; shift; exec \"$@\"",
        "sh",
        limit.as_str(),
    ]);
    command
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn read_ready(child: &mut Child) {
    let mut ready = [0_u8; b"ready\n".len()];
    child
        .stdout
        .as_mut()
        .expect("helper stdout should be piped")
        .read_exact(&mut ready)
        .expect("the helper should write its readiness line");
    assert_eq!(ready, *b"ready\n", "the helper should announce readiness");
}

/// Accepts one connection from a nonblocking listener. Fails the test instead of blocking forever
/// when no connection arrives in time.
fn accept_within(listener: &UnixListener, timeout: Duration) -> UnixStream {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((connection, _)) => return connection,
            Err(error) => {
                assert!(
                    error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline,
                    "the fake relay should receive the bridge's connection; error: {error}"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn internal_relay_rejects_missing_and_malformed_allowlist_arguments() {
    let missing = command(&["__relay"]);
    let malformed = command(&["__relay", "/tmp/carcel-egress.sock", "not-a-host"]);
    assert!(
        !missing.status.success()
            && stderr(&missing).contains("invalid internal egress command arguments"),
        "the relay should require a socket path and an allowlisted destination"
    );
    assert!(
        !malformed.status.success() && stderr(&malformed).contains("invalid egress destination"),
        "the relay should reject malformed destinations before binding a socket"
    );
}

#[test]
fn internal_relay_rejects_non_absolute_socket_paths_and_empty_allowlists() {
    let relative = command(&["__relay", "relative.sock", "example.com:443"]);
    let empty = command(&["__relay", "/tmp/carcel-egress.sock"]);
    assert!(
        !relative.status.success()
            && stderr(&relative).contains("invalid internal egress command arguments"),
        "the relay socket path should be absolute"
    );
    assert!(
        !empty.status.success()
            && stderr(&empty).contains("invalid internal egress command arguments"),
        "the relay should not start with an empty allowlist"
    );
}

#[test]
fn internal_bridge_rejects_malformed_arguments() {
    let missing = command(&["__bridge"]);
    let missing_port = command(&["__bridge", "/tmp/carcel-egress.sock"]);
    let zero_port = command(&["__bridge", "/tmp/carcel-egress.sock", "0"]);
    let relative = command(&["__bridge", "relative.sock", "3128"]);
    let extra = command(&["__bridge", "/tmp/carcel-egress.sock", "3128", "extra"]);
    let non_unicode_port = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg("__bridge")
        .arg("/tmp/carcel-egress.sock")
        .arg(OsString::from_vec(vec![0xff]))
        .output()
        .expect("the carcel binary should start");
    assert!(
        [
            missing,
            missing_port,
            zero_port,
            relative,
            extra,
            non_unicode_port
        ]
        .iter()
        .all(|output| {
            !output.status.success()
                && stderr(output).contains("invalid internal egress command arguments")
        }),
        "the bridge should reject missing, invalid, relative, extra, or non-Unicode arguments"
    );
}

#[test]
fn internal_relay_announces_readiness_and_stops_at_eof() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::null())
        .output()
        .expect("the relay command should start");
    assert!(
        output.status.success() && output.stdout == b"ready\n",
        "the relay should announce readiness and exit cleanly when its parent closes stdin; stdout: {:?}; stderr: {}",
        output.stdout,
        stderr(&output)
    );
}

#[test]
fn internal_relay_reports_socket_bind_failures() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    fs::write(&socket, b"not a socket").expect("the conflicting socket path should be created");
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let output = command(&["__relay", socket_text, "example.com:443"]);
    assert!(
        !output.status.success() && stderr(&output).contains("bind the host relay socket"),
        "a pre-existing socket path should prevent the relay from starting; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_relay_reports_readiness_write_failures() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let stdout = OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("the full device should open for writing");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .output()
        .expect("the relay command should start");
    assert!(
        !output.status.success() && stderr(&output).contains("write helper readiness"),
        "the relay should report a readiness-pipe write failure; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_relay_reports_accept_resource_exhaustion() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let mut child = limited_command(4, &["__relay", socket_text, "example.com:443"])
        .spawn()
        .expect("the relay command should start");
    read_ready(&mut child);
    drop(UnixStream::connect(&socket).expect("the relay socket should accept a queued connection"));
    thread::sleep(Duration::from_millis(150));
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .expect("the relay should stop when its control pipe closes");
    assert!(
        output.status.success()
            && stderr(&output).contains("egress relay accept")
            && stderr(&output).contains("Too many open files"),
        "the relay should report accept resource exhaustion without losing control-pipe shutdown; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_relay_reports_control_pipe_read_failures() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let input = fs::File::open(&fixture.path).expect("the fixture directory should open");
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::from(input))
        .output()
        .expect("the relay command should start");
    assert!(
        !output.status.success()
            && output.stdout == b"ready\n"
            && stderr(&output).contains("read the egress control pipe")
            && stderr(&output).contains("Is a directory"),
        "the relay should report a control-pipe read error after becoming ready; stdout: {:?}; stderr: {}",
        output.stdout,
        stderr(&output)
    );
}

#[test]
fn internal_relay_prints_a_control_pipe_error_once() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let input = fs::File::open(&fixture.path).expect("the fixture directory should open");
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::from(input))
        .output()
        .expect("the relay command should start");
    let reports = stderr(&output)
        .lines()
        .filter(|line| line.starts_with("carcel:"))
        .count();
    assert!(
        !output.status.success() && reports == 1,
        "the control-pipe error should be printed as exactly one report; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_bridge_announces_readiness_and_stops_at_eof() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("a loopback port should be reserved");
    let port = reservation
        .local_addr()
        .expect("the loopback address should exist")
        .port();
    drop(reservation);
    let socket_text = fixture
        .socket()
        .to_str()
        .expect("the socket path should be UTF-8")
        .to_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__bridge", &socket_text, &port.to_string()])
        .stdin(Stdio::null())
        .output()
        .expect("the bridge command should start");
    assert!(
        output.status.success() && output.stdout == b"ready\n",
        "the bridge should announce readiness and exit cleanly when its helper pipe closes; stdout: {:?}; stderr: {}",
        output.stdout,
        stderr(&output)
    );
}

#[test]
fn internal_bridge_reports_relay_socket_failures() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("a loopback port should be reserved");
    let port = reservation
        .local_addr()
        .expect("the loopback address should exist")
        .port();
    drop(reservation);
    let socket_text = fixture
        .socket()
        .to_str()
        .expect("the socket path should be UTF-8")
        .to_owned();
    let mut child = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__bridge", &socket_text, &port.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the bridge command should start");
    read_ready(&mut child);
    drop(
        TcpStream::connect(("127.0.0.1", port))
            .expect("the bridge should accept a loopback connection"),
    );
    thread::sleep(Duration::from_millis(50));
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .expect("the bridge should stop when its helper pipe closes");
    assert!(
        output.status.success()
            && stderr(&output).contains("egress bridge connection")
            && stderr(&output).contains("No such file or directory"),
        "the bridge should report a missing host relay socket and shut down cleanly; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_bridge_forwards_a_connection_to_the_relay_socket() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let relay = UnixListener::bind(&socket).expect("the fake relay socket should be bound");
    relay
        .set_nonblocking(true)
        .expect("the fake relay socket should accept a nonblocking listener");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("a loopback port should be reserved");
    let port = reservation
        .local_addr()
        .expect("the loopback address should exist")
        .port();
    drop(reservation);
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let mut child = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__bridge", socket_text, &port.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the bridge command should start");
    read_ready(&mut child);
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .expect("the bridge should accept a loopback connection");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the test connection should accept a read timeout");
    client
        .write_all(b"request")
        .expect("the bridge should accept the guest's bytes");
    client
        .shutdown(Shutdown::Write)
        .expect("the test connection should close its write side");
    let mut server = accept_within(&relay, Duration::from_secs(10));
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the relay connection should accept a read timeout");
    let mut request = Vec::new();
    server
        .read_to_end(&mut request)
        .expect("the relay should read the request until the bridge closes its write side");
    server
        .write_all(b"response")
        .expect("the relay should write its response");
    drop(server);
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .expect("the bridge should forward the response until the relay closes");
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .expect("the bridge should stop when its helper pipe closes");
    assert!(
        output.status.success()
            && stderr(&output).is_empty()
            && request == b"request"
            && response == b"response",
        "a forwarded connection should complete without a report; request: {request:?}; response: {response:?}; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_bridge_reports_accept_resource_exhaustion() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("a loopback port should be reserved");
    let port = reservation
        .local_addr()
        .expect("the loopback address should exist")
        .port();
    drop(reservation);
    let socket_text = fixture
        .socket()
        .to_str()
        .expect("the socket path should be UTF-8")
        .to_owned();
    let mut child = limited_command(4, &["__bridge", &socket_text, &port.to_string()])
        .spawn()
        .expect("the bridge command should start");
    read_ready(&mut child);
    drop(
        TcpStream::connect(("127.0.0.1", port))
            .expect("the bridge listener should queue a connection"),
    );
    thread::sleep(Duration::from_millis(150));
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .expect("the bridge should stop when its helper pipe closes");
    assert!(
        output.status.success()
            && stderr(&output).contains("egress bridge accept")
            && stderr(&output).contains("Too many open files"),
        "the bridge should report accept resource exhaustion and stop cleanly; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_bridge_reports_loopback_bind_conflicts() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("a loopback port should be reserved");
    let port = reservation
        .local_addr()
        .expect("the loopback address should exist")
        .port();
    let socket_text = fixture
        .socket()
        .to_str()
        .expect("the socket path should be UTF-8")
        .to_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__bridge", &socket_text, &port.to_string()])
        .stdin(Stdio::null())
        .output()
        .expect("the bridge command should start");
    assert!(
        !output.status.success() && stderr(&output).contains("bind the loopback proxy"),
        "a loopback port already in use should prevent the bridge from starting; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_relay_rejects_non_unicode_destinations() {
    let path = env::temp_dir().join(format!(
        "carcel-egress-nonunicode-{}.sock",
        std::process::id()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg("__relay")
        .arg(path)
        .arg(OsString::from_vec(vec![0xff]))
        .output()
        .expect("the carcel binary should start");
    assert!(
        !output.status.success()
            && stderr(&output).contains("invalid internal egress command arguments"),
        "non-Unicode destination text should be refused; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_bridge_reports_readiness_write_failures() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("a loopback port should be reserved");
    let port = reservation
        .local_addr()
        .expect("the loopback address should exist")
        .port();
    drop(reservation);
    let stdout = OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("the full device should open for writing");
    let socket_text = fixture
        .socket()
        .to_str()
        .expect("the socket path should be UTF-8")
        .to_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__bridge", &socket_text, &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .output()
        .expect("the bridge command should start");
    assert!(
        !output.status.success() && stderr(&output).contains("write helper readiness"),
        "the bridge should report a readiness-pipe write failure; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_relay_fails_when_control_and_diagnostics_both_fail() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    // The control socket's read times out, so the control read fails two seconds after the relay
    // starts. The denied CONNECT is answered before then, so the relay has a report to write.
    let (control, _peer) = UnixStream::pair().expect("the control socket pair should be created");
    control
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("the control socket should accept a read timeout");
    let diagnostics = OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("the full device should open for writing");
    // The relay prints its final error to the same full device, so the message cannot be read.
    // The exit status is the only observable result.
    let mut child = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::from(OwnedFd::from(control)))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(diagnostics))
        .spawn()
        .expect("the relay command should start");
    read_ready(&mut child);
    assert!(
        denied_connect(&socket).starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
        "the relay should answer the denied CONNECT before its control read fails"
    );
    let output = child
        .wait_with_output()
        .expect("the relay should stop when its control read fails");
    assert!(
        !output.status.success(),
        "the relay should fail when its control pipe and diagnostics both fail"
    );
}

#[test]
fn internal_relay_fails_when_connection_diagnostics_cannot_be_written() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let diagnostics = OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("the full device should open for writing");
    let mut child = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(diagnostics))
        .spawn()
        .expect("the relay command should start");
    read_ready(&mut child);
    let mut connection =
        UnixStream::connect(&socket).expect("the relay socket should accept a connection");
    connection
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the test connection should accept a read timeout");
    connection
        .write_all(b"CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example:443\r\n\r\n")
        .expect("the relay should accept a CONNECT request");
    let mut response = Vec::new();
    connection
        .read_to_end(&mut response)
        .expect("the relay should answer the denied CONNECT request");
    assert!(
        response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
        "the relay should refuse the unlisted destination; response: {:?}",
        response
    );
    // The relay logs the refused connection only after answering it, and joins that connection's
    // thread before it returns, so the report exists by the time its control pipe closes.
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .expect("the relay should stop when its control pipe closes");
    assert!(
        !output.status.success(),
        "the relay should fail when its connection report cannot be written"
    );
}

#[test]
fn internal_relay_tunnels_an_allowlisted_connect_without_a_report() {
    let upstream = TcpListener::bind("127.0.0.1:0").expect("a loopback upstream should be bound");
    let port = upstream
        .local_addr()
        .expect("the upstream address should exist")
        .port();
    let destination = format!("127.0.0.1:{port}");
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let mut child = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, &destination])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the relay command should start");
    read_ready(&mut child);
    let mut client =
        UnixStream::connect(&socket).expect("the relay socket should accept a connection");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the test connection should accept a read timeout");
    client
        .write_all(
            format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n").as_bytes(),
        )
        .expect("the relay should accept a CONNECT request");
    let mut established = [0_u8; b"HTTP/1.1 200 Connection established\r\n\r\n".len()];
    client
        .read_exact(&mut established)
        .expect("the relay should establish the tunnel");
    assert_eq!(
        established, *b"HTTP/1.1 200 Connection established\r\n\r\n",
        "the allowlisted CONNECT should be established"
    );
    // The relay connects upstream before it answers, so the upstream connection is already queued.
    // Closing the client's write side ends the tunnel's client-to-upstream direction, and the
    // upstream then closes, which ends the other direction.
    client
        .shutdown(Shutdown::Write)
        .expect("the test connection should close its write side");
    let (mut server, _) = upstream
        .accept()
        .expect("the relay should have connected to the upstream");
    let mut request = Vec::new();
    server
        .read_to_end(&mut request)
        .expect("the upstream should see the end of the tunnel's request");
    drop(server);
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .expect("the tunnel should end when the upstream closes");
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .expect("the relay should stop when its control pipe closes");
    assert!(
        output.status.success()
            && stderr(&output).is_empty()
            && request.is_empty()
            && response.is_empty(),
        "an allowlisted CONNECT should be tunneled without a report; stderr: {}",
        stderr(&output)
    );
}

/// The relay keeps at most this many diagnostics. Tests cannot read the relay's private constant,
/// so this copies it.
const REPORT_LIMIT: usize = 64;

/// Sends one denied CONNECT request on its own connection and returns the relay's whole response.
fn denied_connect(socket: &Path) -> Vec<u8> {
    let mut connection =
        UnixStream::connect(socket).expect("the relay socket should accept a connection");
    connection
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the test connection should accept a read timeout");
    connection
        .write_all(b"CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example:443\r\n\r\n")
        .expect("the relay should accept a CONNECT request");
    let mut response = Vec::new();
    connection
        .read_to_end(&mut response)
        .expect("the relay should answer the denied CONNECT request");
    response
}

/// Runs the relay with one allowlisted destination, sends `count` denied CONNECT requests one at a
/// time, and returns the relay's output after its control pipe closes.
fn relay_after_denied_connections(count: usize) -> Output {
    let fixture = Fixture::new().expect("the fixture should be created");
    let socket = fixture.socket();
    let socket_text = socket.to_str().expect("the socket path should be UTF-8");
    let mut child = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["__relay", socket_text, "example.com:443"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the relay command should start");
    read_ready(&mut child);
    for client in 0..count {
        let response = denied_connect(&socket);
        assert!(
            response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
            "denied client {client} should still receive 403; response: {response:?}"
        );
    }
    drop(child.stdin.take());
    child
        .wait_with_output()
        .expect("the relay should stop when its control pipe closes")
}

#[test]
fn internal_relay_shows_every_report_up_to_the_limit() {
    let output = relay_after_denied_connections(REPORT_LIMIT);
    assert!(
        output.status.success()
            && stderr(&output).matches("egress relay connection:").count() == REPORT_LIMIT
            && !stderr(&output).contains("not shown"),
        "every report up to the limit should be shown with no suppression line; stderr: {}",
        stderr(&output)
    );
}

#[test]
fn internal_relay_counts_the_reports_beyond_the_limit() {
    let output = relay_after_denied_connections(REPORT_LIMIT + 6);
    assert!(
        output.status.success()
            && stderr(&output).matches("egress relay connection:").count() == REPORT_LIMIT
            && stderr(&output).lines().next_back()
                == Some("carcel: 6 more egress reports were not shown"),
        "the relay should show {REPORT_LIMIT} reports and end with a line counting the other 6; stderr: {}",
        stderr(&output)
    );
}

/// Returns the pid of the relay that the jail process `jail` started, if it is running. The relay
/// is the process whose arguments are `__relay` and whose socket lies in a directory that the jail
/// named with its own pid.
fn find_relay(jail: u32) -> io::Result<Option<u32>> {
    let directory = format!("carcel-egress-{jail}-");
    for dir_entry in fs::read_dir("/proc")? {
        let entry = dir_entry?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
        else {
            continue;
        };
        let cmdline = match fs::read(entry.path().join("cmdline")) {
            Ok(cmdline) => cmdline,
            // The process exited after the directory listing was read.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let text = String::from_utf8_lossy(&cmdline);
        let mut arguments = text.split('\0');
        if arguments.nth(1) == Some("__relay")
            && arguments
                .next()
                .is_some_and(|socket| socket.contains(directory.as_str()))
        {
            return Ok(Some(
                pid.parse().expect("a numeric /proc entry should be a pid"),
            ));
        }
    }
    Ok(None)
}

#[test]
fn relay_starts_with_an_empty_environment() {
    let fixture = Fixture::new().expect("the fixture should be created");
    let config = fixture.path.join("policy.toml");
    fs::write(&config, "[egress]\nallow = [\"example.com:443\"]\n")
        .expect("the policy should be written");
    let project = fixture.path.join("project");
    fs::create_dir(&project).expect("the project directory should be created");
    let mut jail = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg("jail")
        .arg("--config")
        .arg(&config)
        .arg(&project)
        .args(["--", "/bin/cat"])
        .env("CARCEL_TEST_HOST_VARIABLE", "host-value")
        // The relay's socket lives under TMPDIR, and its path must fit in `sun_path` (108 bytes).
        // The fixture path is too long for that.
        .env("TMPDIR", "/tmp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the carcel binary should start");
    let deadline = Instant::now() + Duration::from_secs(5);
    let relay = loop {
        if let Some(relay) = find_relay(jail.id()).expect("/proc should be readable") {
            break relay;
        }
        assert!(
            Instant::now() < deadline,
            "the relay should start before its guest"
        );
        thread::sleep(Duration::from_millis(5));
    };
    let environment = fs::read(format!("/proc/{relay}/environ"))
        .expect("the relay's environment should be readable");
    // The guest is `cat`, which waits for its stdin to close, so the relay is still running here.
    drop(jail.stdin.take());
    let output = jail
        .wait_with_output()
        .expect("the jail should finish after its guest exits");
    assert!(
        output.status.success() && environment.is_empty(),
        "the relay should start with an empty environment; environment: {environment:?}; stderr: {}",
        stderr(&output)
    );
}
