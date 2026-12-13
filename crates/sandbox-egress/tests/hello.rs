//! The TLS ClientHello that the CONNECT relay reads after admitting a request. Each test sends a
//! real CONNECT request and a hand-built hello through `serve_connection`, as a browser would.

mod common;

use sandbox_egress::{ConnectionError, Destination, HelloError, serve_connection};
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

/// A ClientHello in one handshake record that carries `extensions`. The cipher suite, random, and
/// compression methods are fixed, because the relay reads none of them.
fn client_hello(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3]; // legacy_version
    body.extend_from_slice(&[0x5a; 32]); // random
    body.push(0); // empty session id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    body.extend_from_slice(&common::u16be(
        u16::try_from(extensions.len()).expect("the test extensions should fit in u16"),
    ));
    body.extend_from_slice(extensions);

    let mut message = vec![1]; // ClientHello
    message.extend_from_slice(&common::u24be(body.len()));
    message.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01]; // handshake, with the TLS 1.0 record version
    record.extend_from_slice(&common::u16be(
        u16::try_from(message.len()).expect("the test message should fit in u16"),
    ));
    record.extend_from_slice(&message);
    record
}

/// Sends `CONNECT localhost:<port>` and then `hello` through `serve_connection`, with an upstream
/// listening on that port, and returns the relay's outcome.
fn relay_hello(hello: &[u8]) -> Result<Destination, ConnectionError> {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(hello);
        let (outcome, _response) = common::exchange(&allowed, &payload);
        outcome
    })
}

#[test]
fn esni_extension_is_refused_like_ech() {
    let mut extensions = common::sni_extension(&[common::host_entry("localhost")]);
    extensions.extend_from_slice(&common::extension(0xffce, b"encrypted server name"));
    let outcome = relay_hello(&client_hello(&extensions));
    assert!(
        matches!(
            outcome,
            Err(ConnectionError::Hello {
                source: HelloError::EncryptedClientHello,
                ..
            })
        ),
        "ESNI (0xffce) should be refused as EncryptedClientHello, since its name cannot be \
         checked; got {outcome:?}"
    );
}

#[test]
fn host_name_of_254_octets_is_refused() {
    let name = "a".repeat(254);
    let extensions = common::sni_extension(&[common::host_entry(&name)]);
    let outcome = relay_hello(&client_hello(&extensions));
    assert!(
        matches!(
            outcome,
            Err(ConnectionError::Hello {
                source: HelloError::InvalidServerName,
                ..
            })
        ),
        "a host_name longer than 253 octets should be refused as InvalidServerName; got {outcome:?}"
    );
}

#[test]
fn host_name_of_253_octets_reaches_the_name_check() {
    // The relay checks only the octet count here, so a single label is enough.
    let name = "a".repeat(253);
    let extensions = common::sni_extension(&[common::host_entry(&name)]);
    let outcome = relay_hello(&client_hello(&extensions));
    assert!(
        matches!(
            &outcome,
            Err(ConnectionError::ServerNameMismatch { server_name, .. })
                if server_name.len() == 253
        ),
        "a 253-octet host_name should pass the length check and mismatch localhost; got {outcome:?}"
    );
}

#[test]
fn client_that_drips_its_hello_hits_the_handshake_deadline() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let (server, mut client) = UnixStream::pair().expect("the socket pair should be created");
        let relay = scope.spawn(move || {
            let begun = Instant::now();
            let relayed = serve_connection(server, &allowed);
            (relayed, begun.elapsed())
        });
        client
            .write_all(&common::connect_head(&authority))
            .expect("the test client should write its CONNECT request");
        // A record header that declares 256 payload octets. The client then sends one octet every
        // 3 s, so the payload is still incomplete when the 10 s handshake deadline passes.
        client
            .write_all(&[0x16, 0x03, 0x01, 0x01, 0x00])
            .expect("the test client should write the record header");
        let give_up = Instant::now() + Duration::from_secs(20);
        while Instant::now() < give_up {
            thread::sleep(Duration::from_secs(3));
            if let Err(write_error) = client.write_all(&[0]) {
                // The relay closes after its deadline, which makes the next write fail.
                assert!(
                    matches!(
                        write_error.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ),
                    "a write after the relay closed should fail with BrokenPipe or \
                     ConnectionReset; got {write_error}"
                );
                break;
            }
        }
        // Half-closing ends a relay that is still reading, so the join below cannot hang. Dropping
        // the client would reset the relay while the unread 200 response is still queued.
        client
            .shutdown(Shutdown::Write)
            .expect("the test client should half-close");
        let (outcome, elapsed) = relay.join().expect("the relay thread should not panic");
        assert!(
            matches!(
                &outcome,
                Err(ConnectionError::Hello { source: HelloError::Io(io_error), .. })
                    if io_error.kind() == io::ErrorKind::WouldBlock
            ),
            "the socket timeout should end the drip-fed hello with WouldBlock; got {outcome:?}"
        );
        assert!(
            elapsed < Duration::from_secs(12),
            "the relay should give up at its 10 s handshake deadline, but took {elapsed:?}"
        );
    });
}
