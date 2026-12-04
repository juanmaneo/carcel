use sandbox_fake_pal::FakePal;
use sandbox_pal::Pal;
use std::{io::ErrorKind, net::SocketAddr};

fn addr(text: &str) -> SocketAddr {
    text.parse()
        .expect("the test address should be a valid socket address")
}

#[test]
fn connect_is_refused_for_an_address_nobody_listens_on() {
    let pal = FakePal::new();

    let error = pal
        .connect(addr("127.0.0.1:8080"))
        .expect_err("a connection without a listener should be refused");

    assert_eq!(
        error.kind(),
        ErrorKind::ConnectionRefused,
        "an unlistened address should report ConnectionRefused"
    );
    assert_eq!(
        pal.call_count(),
        1,
        "the refused connection should still count as one PAL call"
    );
}

#[test]
fn connect_succeeds_only_for_the_exact_listened_address() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"");

    pal.connect(addr("127.0.0.1:8080"))
        .expect("a listened address should accept a connection");
    let other_port = pal
        .connect(addr("127.0.0.1:8081"))
        .expect_err("a different port on the same host should be refused");
    let other_host = pal
        .connect(addr("10.0.0.1:8080"))
        .expect_err("a different host with the same port should be refused");

    assert_eq!(other_port.kind(), ErrorKind::ConnectionRefused);
    assert_eq!(other_host.kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn recv_returns_the_inbound_script_in_order_then_end_of_stream() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"hello");
    let socket = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the listened address should accept a connection");

    let mut first = [0_u8; 3];
    let mut second = [0_u8; 8];
    assert_eq!(
        pal.recv(&socket, &mut first)
            .expect("the first receive should succeed"),
        3,
        "a receive should return at most the buffer length"
    );
    assert_eq!(&first, b"hel");
    assert_eq!(
        pal.recv(&socket, &mut second)
            .expect("the second receive should succeed"),
        2,
        "a receive should return only the remaining script bytes"
    );
    assert_eq!(&second[..2], b"lo");
    assert_eq!(
        pal.recv(&socket, &mut second)
            .expect("a receive after the script should succeed"),
        0,
        "a receive after the script should report end of stream"
    );
}

#[test]
fn recv_into_an_empty_buffer_returns_zero_and_keeps_the_script() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"data");
    let socket = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the listened address should accept a connection");

    assert_eq!(
        pal.recv(&socket, &mut [])
            .expect("an empty receive should succeed"),
        0,
        "an empty buffer should receive nothing"
    );
    let mut buf = [0_u8; 4];
    assert_eq!(
        pal.recv(&socket, &mut buf)
            .expect("the script should still be available"),
        4,
        "an empty receive should not consume the script"
    );
    assert_eq!(&buf, b"data");
}

#[test]
fn each_connection_reads_its_own_copy_of_the_script() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"abc");
    let first = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the first connection should be accepted");
    let second = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the second connection should be accepted");

    let mut from_first = [0_u8; 3];
    let mut from_second = [0_u8; 3];
    pal.recv(&first, &mut from_first)
        .expect("the first connection should read");
    pal.recv(&second, &mut from_second)
        .expect("the second connection should read");

    assert_eq!(&from_first, b"abc");
    assert_eq!(
        &from_second, b"abc",
        "the second connection should still see the whole script"
    );
}

#[test]
fn sent_bytes_are_kept_per_address_and_returned_in_order() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"");
    pal.listen(addr("127.0.0.1:8081"), b"");
    let socket = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the listened address should accept a connection");

    assert_eq!(
        pal.send(&socket, b"ping ")
            .expect("the first send should succeed"),
        5,
        "a send should report every byte as accepted"
    );
    pal.send(&socket, b"pong")
        .expect("the second send should succeed");

    assert_eq!(
        pal.sent_to(addr("127.0.0.1:8080")),
        b"ping pong".to_vec(),
        "the bytes sent to the listener should be retained in order"
    );
    assert!(
        pal.sent_to(addr("127.0.0.1:8081")).is_empty(),
        "bytes sent to one listener should not appear for another"
    );
}

#[test]
fn sent_to_an_address_without_a_listener_is_empty() {
    let pal = FakePal::new();

    assert!(
        pal.sent_to(addr("127.0.0.1:9")).is_empty(),
        "an address that never listened should have no sent bytes"
    );
}

#[test]
fn relistening_replaces_the_script_but_keeps_the_sent_log() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"old");
    let old_socket = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the first connection should be accepted");
    pal.send(&old_socket, b"one")
        .expect("the send before relisten should succeed");

    pal.listen(addr("127.0.0.1:8080"), b"new");
    let new_socket = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the connection after relisten should be accepted");
    let mut buf = [0_u8; 3];
    pal.recv(&new_socket, &mut buf)
        .expect("the new connection should read");
    pal.send(&new_socket, b"two")
        .expect("the send after relisten should succeed");

    assert_eq!(
        &buf, b"new",
        "connections after relisten should read the new script"
    );
    assert_eq!(
        pal.sent_to(addr("127.0.0.1:8080")),
        b"onetwo".to_vec(),
        "relisten should keep the bytes sent before it"
    );
}

#[test]
fn socket_operations_count_as_pal_calls() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"x");
    let socket = pal
        .connect(addr("127.0.0.1:8080"))
        .expect("the listened address should accept a connection");
    assert_eq!(pal.call_count(), 1, "connect should count as one call");

    let mut buf = [0_u8; 1];
    pal.send(&socket, b"y")
        .expect("send should succeed for the counting check");
    pal.recv(&socket, &mut buf)
        .expect("recv should succeed for the counting check");

    assert_eq!(
        pal.call_count(),
        3,
        "send and recv should each count as one call"
    );
}
