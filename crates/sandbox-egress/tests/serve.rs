use sandbox_egress::{serve, wait_for_eof};
use std::io::{self, Cursor, Read};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::Duration;

#[test]
fn wait_for_eof_discards_input_until_the_control_pipe_closes() {
    let input = Cursor::new(b"control bytes are ignored".to_vec());
    wait_for_eof(input).expect("EOF should stop the watcher");
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "test control-pipe failure",
        ))
    }
}

#[test]
fn wait_for_eof_returns_control_pipe_read_errors() {
    let error = wait_for_eof(FailingReader).expect_err("read errors should reach the caller");
    assert_eq!(
        error.kind(),
        io::ErrorKind::ConnectionReset,
        "the original read error should be preserved"
    );
}

#[test]
fn serve_handles_each_connection_and_reports_failures() {
    let (first, _first_peer) = UnixStream::pair().expect("a pair should be created");
    let (second, _second_peer) = UnixStream::pair().expect("a pair should be created");
    let items: Vec<io::Result<UnixStream>> = vec![
        Ok(first),
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "test accept failure",
        )),
        Ok(second),
    ];
    let handled = AtomicUsize::new(0);
    let reports = Mutex::new(Vec::new());
    serve(
        items,
        |stream| {
            handled.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        },
        |error| {
            reports
                .lock()
                .expect("the report lock should not be poisoned")
                .push(error.kind());
        },
    );
    assert_eq!(
        handled.load(Ordering::SeqCst),
        2,
        "both accepted connections should be handled"
    );
    assert_eq!(
        reports
            .lock()
            .expect("the report lock should not be poisoned")
            .as_slice(),
        &[io::ErrorKind::ConnectionAborted],
        "the accept failure should be reported exactly once"
    );
}

/// The number of handlers that may run at once. It mirrors the private `MAX_CONCURRENT_CONNECTIONS`.
const CONNECTION_LIMIT: usize = 64;

#[test]
fn connection_beyond_the_limit_is_dropped_and_reported_while_every_slot_is_busy() {
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let mut holders = Vec::new();
    let mut accepted: Vec<io::Result<UnixStream>> = Vec::new();
    for _ in 0..CONNECTION_LIMIT {
        let (server, client) = UnixStream::pair().expect("a pair should be created");
        holders.push(client);
        accepted.push(Ok(server));
    }
    let (refused_server, mut refused) = UnixStream::pair().expect("a pair should be created");
    accepted.push(Ok(refused_server));
    refused
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the refused client should accept a read timeout");
    let reports = Mutex::new(Vec::new());
    thread::scope(|scope| {
        let serving = scope.spawn(|| {
            serve(
                accepted,
                |_stream| {
                    release_rx
                        .lock()
                        .expect("the release lock should not be poisoned")
                        .recv()
                        .expect("a release should arrive");
                },
                |error| {
                    reports
                        .lock()
                        .expect("the report lock should not be poisoned")
                        .push(error.to_string());
                },
            );
        });
        let mut bytes = Vec::new();
        let refusal = refused.read_to_end(&mut bytes);
        // One release per connection, so every handler can finish even if the limit were broken.
        for _ in 0..=CONNECTION_LIMIT {
            release_tx
                .send(())
                .expect("a handler should be waiting for a release");
        }
        serving.join().expect("the serve thread should not panic");
        refusal.expect("the refused client should see end of stream, not a timeout");
        assert!(
            bytes.is_empty(),
            "the refused client should receive no bytes"
        );
    });
    let reports = reports
        .into_inner()
        .expect("the report lock should not be poisoned");
    assert_eq!(
        reports.len(),
        1,
        "only the connection beyond the limit should be reported"
    );
    assert!(
        reports[0].contains("limit"),
        "the report should say the limit was reached; got `{}`",
        reports[0]
    );
}
