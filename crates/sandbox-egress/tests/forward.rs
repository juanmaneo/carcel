mod common;

use sandbox_egress::forward_connection;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;

#[test]
fn missing_relay_socket_names_the_path() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("the listener should bind");
    let client = TcpStream::connect(listener.local_addr().expect("the address should exist"))
        .expect("the client should connect");
    let missing = common::missing_socket();
    let error =
        forward_connection(client, &missing).expect_err("a missing relay socket should fail");
    assert!(
        error.to_string().contains(&missing.display().to_string()),
        "the error should name the socket path; got `{error}`"
    );
}

#[test]
fn relays_bytes_between_tcp_and_the_socket() {
    let socket = common::socket_path();
    let unix = common::bind_unix(&socket);
    let tcp = TcpListener::bind("127.0.0.1:0").expect("the listener should bind");
    let guest = TcpStream::connect(tcp.local_addr().expect("the address should exist"))
        .expect("the guest should connect");
    let (mut peer, _) = tcp.accept().expect("the peer should be accepted");
    thread::scope(|scope| {
        let relay = scope.spawn(move || {
            let (mut stream, _) = unix.accept().expect("the relay should accept");
            let mut buffer = [0_u8; 5];
            stream
                .read_exact(&mut buffer)
                .expect("the relay should read");
            stream
                .write_all(&buffer)
                .expect("the relay should write back");
            let mut rest = Vec::new();
            stream
                .read_to_end(&mut rest)
                .expect("the relay should drain");
        });
        let forwarded = scope.spawn(|| forward_connection(guest, &socket));
        peer.write_all(b"hello").expect("the peer should write");
        let mut echoed = [0_u8; 5];
        peer.read_exact(&mut echoed)
            .expect("the peer should read the echo");
        assert_eq!(&echoed, b"hello", "bytes should cross the bridge both ways");
        peer.shutdown(Shutdown::Write)
            .expect("the peer should half-close");
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).expect("the peer should drain");
        forwarded
            .join()
            .expect("the forward thread should not panic")
            .expect("the forward should succeed");
        relay.join().expect("the relay thread should not panic");
    });
    // Best-effort cleanup: a leftover socket file must not mask the test result.
    drop(fs::remove_file(&socket));
}
