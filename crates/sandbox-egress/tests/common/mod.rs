//! Shared helpers for the sandbox-egress integration tests. Everything goes through the public
//! API: `serve_connection` on one end of a socket pair, with the test driving the other end.

#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these helpers"
)]

use sandbox_egress::{ConnectionError, Destination, serve_connection};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static SOCKET_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Parses a destination, which is how every test builds allowlist entries.
pub fn destination(text: &str) -> Destination {
    Destination::parse(text).expect("the test destination should parse")
}

/// Runs `serve_connection` against `payload` written by a scripted client, and returns the relay's
/// result together with every byte the client read back. The client half-closes after writing, so
/// a relay that waits for more input ends through EOF instead of the handshake timeout.
pub fn exchange(
    allowed: &[Destination],
    payload: &[u8],
) -> (Result<Destination, ConnectionError>, Vec<u8>) {
    let (server, mut client) = UnixStream::pair().expect("the socket pair should be created");
    thread::scope(|scope| {
        let relay = scope.spawn(move || serve_connection(server, allowed));
        client
            .write_all(payload)
            .expect("the test client should write its request");
        client
            .shutdown(Shutdown::Write)
            .expect("the test client should half-close");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("the test client should read the reply");
        (
            relay.join().expect("the relay thread should not panic"),
            response,
        )
    })
}

/// The CONNECT request head for `authority`.
pub fn connect_head(authority: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes()
}

/// Binds a loopback TCP listener and returns it with its port. The caller accepts on the listener.
pub fn upstream_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("the upstream should bind");
    let port = listener
        .local_addr()
        .expect("the address should exist")
        .port();
    (listener, port)
}

/// Accepts and drains exactly `connections` upstream sockets, then exits. The bound prevents
/// scoped test threads from waiting forever in `accept` after their test finishes.
pub fn drain_upstream<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    listener: TcpListener,
    connections: usize,
) {
    listener
        .set_nonblocking(true)
        .expect("the upstream should allow nonblocking accept");
    scope.spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        for _ in 0..connections {
            let mut stream = accept_until(&listener, deadline);
            let mut sink = [0_u8; 4096];
            loop {
                match stream.read(&mut sink) {
                    // Best-effort sink: the relay may close the connection mid-drain.
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });
}

/// Accepts one upstream socket and echoes bytes until EOF.
pub fn echo_upstream<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    listener: TcpListener,
) {
    listener
        .set_nonblocking(true)
        .expect("the upstream should allow nonblocking accept");
    scope.spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = accept_until(&listener, deadline);
        let mut buffer = [0_u8; 4096];
        loop {
            match stream.read(&mut buffer) {
                // Best-effort echo: the relay may have gone away.
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stream.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn accept_until(listener: &TcpListener, deadline: Instant) -> TcpStream {
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "the relay should connect to the test upstream before the deadline"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("the test upstream should accept a connection: {error}"),
        }
    }
}

/// Accepts and immediately closes one upstream connection, which lets tunnel-failure tests force
/// the peer to disappear after the TCP connect succeeds.
pub fn close_upstream<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    listener: TcpListener,
) {
    listener
        .set_nonblocking(true)
        .expect("the upstream should allow nonblocking accept");
    scope.spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        drop(accept_until(&listener, deadline));
    });
}

/// A fresh path under the temp directory that does not exist, for a missing relay socket.
pub fn missing_socket() -> PathBuf {
    let serial = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "carcel-egress-test-missing-{}-{serial}.sock",
        std::process::id()
    ))
}

/// A fresh path under the temp directory for a relay socket that the test binds.
pub fn socket_path() -> PathBuf {
    let serial = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "carcel-egress-test-{}-{serial}.sock",
        std::process::id()
    ))
}

pub fn bind_unix(path: &std::path::Path) -> UnixListener {
    UnixListener::bind(path).expect("the test relay socket should bind")
}

// --- TLS ClientHello builders -------------------------------------------------

pub fn u16be(value: u16) -> [u8; 2] {
    value.to_be_bytes()
}

pub fn u24be(value: usize) -> [u8; 3] {
    let bytes = u32::try_from(value)
        .expect("test value fits in u32")
        .to_be_bytes();
    [bytes[1], bytes[2], bytes[3]]
}

/// One TLS record with the given content type and payload.
pub fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    record_with_declared(content_type, payload.len(), payload)
}

/// A record whose header declares `declared` payload bytes, whatever is actually sent.
pub fn record_with_declared(content_type: u8, declared: usize, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type, 3, 3];
    out.extend_from_slice(&u16be(
        u16::try_from(declared).expect("test declared lengths fit in u16"),
    ));
    out.extend_from_slice(payload);
    out
}

/// A handshake message of `message_type` wrapping `body`.
pub fn message(message_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![message_type];
    out.extend_from_slice(&u24be(body.len()));
    out.extend_from_slice(body);
    out
}

/// A ClientHello body with the given extensions block.
pub fn hello_body(extensions: &[u8]) -> Vec<u8> {
    let mut out = vec![3, 3]; // legacy_version
    out.extend_from_slice(&[0_u8; 32]); // random
    out.push(0); // empty session id
    out.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
    out.extend_from_slice(&[1, 0]); // null compression
    out.extend_from_slice(&u16be(
        u16::try_from(extensions.len()).expect("test extensions fit in u16"),
    ));
    out.extend_from_slice(extensions);
    out
}

/// A full single-record ClientHello with the given extensions block.
pub fn hello(extensions: &[u8]) -> Vec<u8> {
    record(22, &message(1, &hello_body(extensions)))
}

/// One extension: type and data.
pub fn extension(extension_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = extension_type.to_be_bytes().to_vec();
    out.extend_from_slice(&u16be(
        u16::try_from(data.len()).expect("test data fits in u16"),
    ));
    out.extend_from_slice(data);
    out
}

/// A server_name extension whose list holds `entries`.
pub fn sni_extension(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for entry in entries {
        list.extend_from_slice(entry);
    }
    let mut data = u16be(u16::try_from(list.len()).expect("test list fits in u16")).to_vec();
    data.extend_from_slice(&list);
    extension(0, &data)
}

/// One server_name list entry: a name type and a name.
pub fn sni_entry(name_type: u8, name: &[u8]) -> Vec<u8> {
    let mut out = vec![name_type];
    out.extend_from_slice(&u16be(
        u16::try_from(name.len()).expect("test name fits in u16"),
    ));
    out.extend_from_slice(name);
    out
}

/// A `host_name` entry for `name`.
pub fn host_entry(name: &str) -> Vec<u8> {
    sni_entry(0, name.as_bytes())
}

/// A valid ClientHello carrying `name` as its single server name.
pub fn hello_with_sni(name: &str) -> Vec<u8> {
    hello(&sni_extension(&[host_entry(name)]))
}
