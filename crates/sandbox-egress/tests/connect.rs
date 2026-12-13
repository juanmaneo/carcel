mod common;

use sandbox_egress::{ConnectionError, HelloError, serve_connection};
use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::thread;

const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// Runs a full allowlisted tunnel through an echo upstream: CONNECT, 200, then bytes echoed back.
#[test]
fn non_socket_client_reports_timeout_setup_failure() {
    let descriptor: OwnedFd = File::open("/dev/null")
        .expect("the null device should open")
        .into();
    let client = UnixStream::from(descriptor);
    let result = serve_connection(client, &[]);
    assert!(
        matches!(result, Err(ConnectionError::Client(_))),
        "setting a socket timeout on a non-socket descriptor should return a client I/O error"
    );
}

#[test]
fn allowed_ip_destination_tunnels_both_ways() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::echo_upstream(scope, listener);
        let authority = format!("127.0.0.1:{port}");
        let allowed = [common::destination(&authority)];
        let (server, mut client) = UnixStream::pair().expect("the socket pair should be created");
        let relay = scope.spawn(move || serve_connection(server, &allowed));

        client
            .write_all(&common::connect_head(&authority))
            .expect("the client should write the CONNECT head");
        let mut head = [0_u8; CONNECTED.len()];
        client.read_exact(&mut head).expect("the 200 should arrive");
        assert_eq!(&head, CONNECTED, "the relay should confirm the tunnel");

        client.write_all(b"ping").expect("the client should write");
        let mut echoed = [0_u8; 4];
        client
            .read_exact(&mut echoed)
            .expect("the echo should arrive");
        assert_eq!(&echoed, b"ping", "bytes should flow through the tunnel");

        client
            .shutdown(Shutdown::Write)
            .expect("the client should half-close");
        let mut rest = Vec::new();
        client
            .read_to_end(&mut rest)
            .expect("the client should drain the reply");
        let outcome = relay.join().expect("the relay thread should not panic");
        assert!(
            matches!(&outcome, Ok(admitted) if *admitted == common::destination(&authority)),
            "the relay should return the admitted destination, got {outcome:?}"
        );
    });
}

#[test]
fn non_connect_method_gets_405() {
    let (outcome, response) = common::exchange(&[], b"GET http://example/ HTTP/1.1\r\n\r\n");
    assert!(
        matches!(outcome, Err(ConnectionError::NotConnect)),
        "a GET should be refused as a non-CONNECT method, got {outcome:?}"
    );
    assert!(
        response.starts_with(b"HTTP/1.1 405")
            && response
                .windows(b"Allow: CONNECT".len())
                .any(|window| window == b"Allow: CONNECT"),
        "the reply should be 405 with Allow: CONNECT, got `{}`",
        String::from_utf8_lossy(&response)
    );
}

#[test]
fn malformed_request_line_gets_400() {
    let (outcome, response) = common::exchange(&[], b"CONNECT\r\n\r\n");
    assert!(
        matches!(outcome, Err(ConnectionError::BadRequest(_))),
        "a one-word request line should be malformed, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 400"), "expected 400");
}

#[test]
fn non_http_version_gets_400() {
    let (outcome, response) = common::exchange(&[], b"CONNECT example.com:443 ftp/1.1\r\n\r\n");
    assert!(
        matches!(outcome, Err(ConnectionError::BadRequest(_))),
        "a non-HTTP version should be malformed, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 400"), "expected 400");
}

#[test]
fn invalid_authority_gets_400() {
    let (outcome, response) = common::exchange(&[], b"CONNECT no-port HTTP/1.1\r\n\r\n");
    assert!(
        matches!(outcome, Err(ConnectionError::InvalidAuthority(_))),
        "an authority without a port should be invalid, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 400"), "expected 400");
}

#[test]
fn non_utf8_head_gets_400() {
    let (outcome, response) = common::exchange(&[], b"\xff\xfe\r\n\r\n");
    assert!(
        matches!(outcome, Err(ConnectionError::BadRequest(_))),
        "a non-UTF-8 head should be malformed, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 400"), "expected 400");
}

#[test]
fn destination_outside_the_allowlist_gets_403() {
    let allowed = [common::destination("127.0.0.1:9")];
    let (outcome, response) = common::exchange(&allowed, b"CONNECT 127.0.0.1:8 HTTP/1.1\r\n\r\n");
    assert!(
        matches!(outcome, Err(ConnectionError::NotAllowed { .. })),
        "a destination outside the allowlist should be refused, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 403"), "expected 403");
}

#[test]
fn unreachable_destination_gets_502() {
    // Bind and drop a listener, so the port is closed and the connect is refused.
    let port = common::upstream_listener().1;
    let authority = format!("127.0.0.1:{port}");
    let allowed = [common::destination(&authority)];
    let (outcome, response) = common::exchange(&allowed, &common::connect_head(&authority));
    assert!(
        matches!(outcome, Err(ConnectionError::Unreachable { .. })),
        "a closed port should be unreachable, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 502"), "expected 502");
}

#[test]
fn unresolvable_name_gets_502() {
    let allowed = [common::destination("nonexistent.invalid:443")];
    let (outcome, response) = common::exchange(
        &allowed,
        b"CONNECT nonexistent.invalid:443 HTTP/1.1\r\n\r\n",
    );
    assert!(
        matches!(outcome, Err(ConnectionError::Unreachable { .. })),
        "a name that does not resolve should be unreachable, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 502"), "expected 502");
}

#[test]
fn oversized_head_gets_400() {
    let payload = vec![b'A'; 8193];
    let (outcome, response) = common::exchange(&[], &payload);
    assert!(
        matches!(outcome, Err(ConnectionError::BadRequest(_))),
        "an oversized head should be refused, got {outcome:?}"
    );
    assert!(response.starts_with(b"HTTP/1.1 400"), "expected 400");
}

#[test]
fn eof_mid_head_is_a_client_error_without_response() {
    let (outcome, response) = common::exchange(&[], b"CONNECT 127.0.0.1:1 HT");
    assert!(
        matches!(outcome, Err(ConnectionError::Client(_))),
        "an EOF mid-head should be a client error, got {outcome:?}"
    );
    assert!(
        response.is_empty(),
        "a client error has no HTTP status to send"
    );
}

#[test]
fn client_that_stops_reading_before_the_200_is_a_client_error() {
    // Kept bound, so the relay's connect succeeds; nothing accepts on it.
    let (_listener, port) = common::upstream_listener();
    let authority = format!("127.0.0.1:{port}");
    let allowed = [common::destination(&authority)];
    let (server, mut client) = UnixStream::pair().expect("the socket pair should be created");
    client
        .write_all(&common::connect_head(&authority))
        .expect("the client should write the CONNECT head");
    // The head is queued before the relay runs, so the relay still reads it and connects. Its 200
    // then goes to a client whose read side is already shut.
    client
        .shutdown(Shutdown::Read)
        .expect("the client should stop reading");
    let outcome = serve_connection(server, &allowed);
    assert!(
        matches!(
            &outcome,
            Err(ConnectionError::Client(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
        ),
        "a 200 written to a client that stopped reading should be a client error, got {outcome:?}"
    );
}

#[test]
fn name_destination_with_matching_sni_is_tunneled() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        // Uppercase on purpose: the comparison must be case-insensitive.
        payload.extend_from_slice(&common::hello_with_sni("LOCALHOST"));
        let (outcome, response) = common::exchange(&allowed, &payload);
        assert!(
            matches!(&outcome, Ok(admitted) if *admitted == common::destination(&authority)),
            "a matching SNI should be admitted, got {outcome:?}"
        );
        assert!(response.starts_with(b"HTTP/1.1 200"), "expected 200");
    });
}

#[test]
fn client_hello_with_other_extensions_is_tunneled() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        // supported_versions and ALPN surround the server_name extension, as in a real hello.
        let mut extensions = common::extension(0x002b, &[2, 3, 4]);
        extensions.extend_from_slice(&common::sni_extension(&[common::host_entry("localhost")]));
        extensions.extend_from_slice(&common::extension(0x0010, &[0, 3, 2, b'h', b'2']));
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&extensions));
        let (outcome, response) = common::exchange(&allowed, &payload);
        assert!(
            matches!(&outcome, Ok(admitted) if *admitted == common::destination(&authority)),
            "a matching SNI beside other extensions should be admitted, got {outcome:?}"
        );
        assert!(response.starts_with(b"HTTP/1.1 200"), "expected 200");
    });
}

#[test]
fn encrypted_client_hello_is_refused_before_the_tunnel_starts() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut extensions = common::sni_extension(&[common::host_entry("localhost")]);
        extensions.extend_from_slice(&common::extension(0xfe0d, b"encrypted hello"));
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&extensions));
        let (outcome, response) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::EncryptedClientHello,
                    ..
                })
            ),
            "ECH must be refused because its inner server name cannot be checked; got {outcome:?}"
        );
        assert!(
            response.starts_with(b"HTTP/1.1 200") && response.len() == CONNECTED.len(),
            "the relay should close after the CONNECT response without starting a tunnel"
        );
    });
}

#[test]
fn sni_mismatch_is_refused_after_the_200() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello_with_sni("other.example"));
        let (outcome, response) = common::exchange(&allowed, &payload);
        assert!(
            matches!(outcome, Err(ConnectionError::ServerNameMismatch { .. })),
            "a different SNI should be refused, got {outcome:?}"
        );
        assert!(
            response.starts_with(b"HTTP/1.1 200") && response.len() == CONNECTED.len(),
            "only the 200 should have been sent before the refusal"
        );
    });
}

#[test]
fn server_name_control_bytes_are_escaped_in_the_mismatch_error() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello_with_sni("local\nhost\x1b[2J"));
        let (outcome, _) = common::exchange(&allowed, &payload);
        let message = outcome
            .expect_err("a server name that differs from the destination should be refused")
            .to_string();
        assert!(
            !message.contains(['\n', '\x1b']),
            "control bytes from the guest should not reach the message; got {message:?}"
        );
        assert!(
            message.contains(r"\n") && message.contains(r"\u{1b}"),
            "control bytes should appear in escaped form; got {message:?}"
        );
    });
}

#[test]
fn non_tls_after_connect_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::record(23, &[]));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::NotTls,
                    ..
                })
            ),
            "plaintext after CONNECT should be refused as non-TLS, got {outcome:?}"
        );
    });
}

#[test]
fn non_handshake_record_after_a_fragment_is_malformed() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::record(22, &[1, 0]));
        payload.extend_from_slice(&common::record(23, &[]));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::Malformed,
                    ..
                })
            ),
            "a non-handshake record after a handshake fragment should be malformed"
        );
    });
}

#[test]
fn truncated_tls_record_header_is_a_client_error() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&[22, 3, 3]);
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::Io(_),
                    ..
                })
            ),
            "an incomplete TLS record header should be a client I/O error"
        );
    });
}

#[test]
fn truncated_tls_record_payload_is_a_client_error() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::record_with_declared(22, 4, &[1]));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::Io(_),
                    ..
                })
            ),
            "an incomplete TLS record payload should be a client I/O error"
        );
    });
}

#[test]
fn malformed_extension_vectors_are_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        let cases = [
            vec![0],
            vec![0, 0],
            common::extension(0, &[0]),
            common::extension(0, &[0, 1, 0]),
            common::extension(0, &[0, 3, 0, 0, 2]),
            common::extension(0, &[0, 1, 1]),
        ];
        common::drain_upstream(scope, listener, cases.len());
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        for extensions in cases {
            let mut payload = common::connect_head(&authority);
            payload.extend_from_slice(&common::hello(&extensions));
            let (outcome, _) = common::exchange(&allowed, &payload);
            assert!(
                matches!(
                    outcome,
                    Err(ConnectionError::Hello {
                        source: HelloError::Malformed,
                        ..
                    })
                ),
                "malformed TLS extension vectors should be refused"
            );
        }
    });
}

#[test]
fn non_client_hello_message_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::record(22, &common::message(2, &[])));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::NotClientHello,
                    ..
                })
            ),
            "a non-ClientHello handshake message should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn oversized_record_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::record_with_declared(22, 20000, &[]));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::TooLarge,
                    ..
                })
            ),
            "a record above 16384 bytes should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn oversized_handshake_message_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        let mut message = vec![1_u8];
        message.extend_from_slice(&common::u24be(20000));
        payload.extend_from_slice(&common::record(22, &message));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::TooLarge,
                    ..
                })
            ),
            "a message above 16 KiB should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn endless_empty_records_are_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        // 8193 empty handshake records push the buffered total past its cap.
        for _ in 0..8193 {
            payload.extend_from_slice(&common::record(22, &[]));
        }
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::TooLarge,
                    ..
                })
            ),
            "an unbounded record stream should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn client_hello_spanning_records_is_accepted() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let full = common::hello_with_sni("localhost");
        let message = &full[5..]; // strip the record header
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::record(22, &message[..3]));
        payload.extend_from_slice(&common::record(22, &message[3..]));
        let (outcome, response) = common::exchange(&allowed, &payload);
        assert!(
            matches!(&outcome, Ok(admitted) if *admitted == common::destination(&authority)),
            "a fragmented ClientHello should be reassembled, got {outcome:?}"
        );
        assert!(response.starts_with(b"HTTP/1.1 200"), "expected 200");
    });
}

#[test]
fn every_truncated_client_hello_prefix_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let extensions = common::sni_extension(&[common::host_entry("localhost")]);
        let body = common::hello_body(&extensions);
        common::drain_upstream(scope, listener, body.len());
        for prefix in 0..body.len() {
            // Declare exactly the delivered length, so the message completes at this prefix and
            // the parser, not the reader, rejects it.
            let mut message = vec![1_u8];
            message.extend_from_slice(&common::u24be(prefix));
            message.extend_from_slice(&body[..prefix]);
            let mut payload = common::connect_head(&authority);
            payload.extend_from_slice(&common::record(22, &message));
            let (outcome, _) = common::exchange(&allowed, &payload);
            assert!(
                outcome.is_err(),
                "a ClientHello truncated to {prefix} of {} bytes should be refused",
                body.len()
            );
        }
    });
}

#[test]
fn hello_without_server_name_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&[]));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::NoServerName,
                    ..
                })
            ),
            "a ClientHello without a server name should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn hello_with_two_server_names_is_ambiguous() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let extensions = common::sni_extension(&[
            common::host_entry("a.example"),
            common::host_entry("b.example"),
        ]);
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&extensions));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::AmbiguousServerName,
                    ..
                })
            ),
            "two server names should be refused as ambiguous, got {outcome:?}"
        );
    });
}

#[test]
fn two_server_name_extensions_are_ambiguous() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let mut extensions = common::sni_extension(&[common::host_entry("a.example")]);
        extensions.extend_from_slice(&common::sni_extension(&[common::host_entry("b.example")]));
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&extensions));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::AmbiguousServerName,
                    ..
                })
            ),
            "two server_name extensions should be refused as ambiguous, got {outcome:?}"
        );
    });
}

#[test]
fn non_host_name_entry_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let extensions = common::sni_extension(&[common::sni_entry(1, b"x")]);
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&extensions));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::InvalidServerName,
                    ..
                })
            ),
            "a non-host_name entry should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn non_utf8_server_name_is_refused() {
    thread::scope(|scope| {
        let (listener, port) = common::upstream_listener();
        common::drain_upstream(scope, listener, 1);
        let authority = format!("localhost:{port}");
        let allowed = [common::destination(&authority)];
        let extensions = common::sni_extension(&[common::sni_entry(0, &[0xff])]);
        let mut payload = common::connect_head(&authority);
        payload.extend_from_slice(&common::hello(&extensions));
        let (outcome, _) = common::exchange(&allowed, &payload);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Hello {
                    source: HelloError::InvalidServerName,
                    ..
                })
            ),
            "a non-UTF-8 server name should be refused, got {outcome:?}"
        );
    });
}

#[test]
fn failed_tunnel_is_reported_with_the_destination() {
    let (listener, port) = common::upstream_listener();
    let authority = format!("127.0.0.1:{port}");
    let allowed = [common::destination(&authority)];
    thread::scope(|scope| {
        common::close_upstream(scope, listener);
        let (server, mut client) = UnixStream::pair().expect("the socket pair should be created");
        let relay = scope.spawn(move || serve_connection(server, &allowed));
        client
            .write_all(&common::connect_head(&authority))
            .expect("the client should write");
        let mut head = [0_u8; CONNECTED.len()];
        client.read_exact(&mut head).expect("the 200 should arrive");
        let chunk = [0_u8; 65536];
        let write_error = loop {
            match client.write(&chunk) {
                Ok(0) => panic!("the client socket should not make a zero-length write"),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => break error,
            }
        };
        assert!(
            matches!(
                write_error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ),
            "the failed tunnel should close the client side, got {write_error}"
        );
        drop(client);
        let outcome = relay.join().expect("the relay thread should not panic");
        assert!(
            matches!(outcome, Err(ConnectionError::Tunnel { .. })),
            "a broken tunnel should be reported, got {outcome:?}"
        );
    });
}

#[test]
fn upstream_reset_before_the_hello_replay_is_a_tunnel_error() {
    let (listener, port) = common::upstream_listener();
    let authority = format!("localhost:{port}");
    let allowed = [common::destination(&authority)];
    let (server, mut client) = UnixStream::pair().expect("the socket pair should be created");
    thread::scope(|scope| {
        let relay = scope.spawn(move || serve_connection(server, &allowed));
        client
            .write_all(&common::connect_head(&authority))
            .expect("the client should write the CONNECT head");
        let mut head = [0_u8; CONNECTED.len()];
        client.read_exact(&mut head).expect("the 200 should arrive");
        // The relay has connected, so the upstream waits unaccepted in the listener's queue.
        // Closing the listener resets that connection before the ClientHello is replayed to it.
        drop(listener);
        client
            .write_all(&common::hello_with_sni("localhost"))
            .expect("the client should write its ClientHello");
        // Half-close so that a relay which does not fail the replay ends instead of waiting.
        client
            .shutdown(Shutdown::Write)
            .expect("the client should half-close");
        let outcome = relay.join().expect("the relay thread should not panic");
        assert!(
            matches!(outcome, Err(ConnectionError::Tunnel { .. })),
            "a ClientHello replayed to a reset upstream should be a tunnel error, got {outcome:?}"
        );
    });
}
