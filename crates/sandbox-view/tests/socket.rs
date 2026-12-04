use sandbox_fake_pal::FakePal;
use sandbox_jail::{Limits, NetworkPolicy, QuotaError};
use sandbox_types::{Credentials, VirtualGid, VirtualUid};
use sandbox_view::Sandbox;
use std::{io::ErrorKind, net::SocketAddr};

fn credentials() -> Credentials {
    Credentials {
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
    }
}

fn peer() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 7))
}

fn allow_peer() -> NetworkPolicy {
    NetworkPolicy::default().allow(peer())
}

fn new_sandbox(pal: FakePal, limits: Limits, network: NetworkPolicy) -> Sandbox<FakePal> {
    Sandbox::new(pal, credentials(), limits)
        .expect("sandbox root")
        .with_network(network)
}

#[test]
fn an_allowlisted_connection_round_trips_bytes_through_the_pal() {
    let pal = FakePal::new();
    pal.listen(peer(), b"reply");
    let view = new_sandbox(pal.clone(), Limits::default(), allow_peer());

    let socket = view
        .connect(peer())
        .expect("the allowlisted peer should accept a connection");
    assert_eq!(
        format!("{socket:?}"),
        "SandboxSocket { .. }",
        "socket debug output should not expose its inner capability"
    );
    let sent = view
        .send(&socket, b"ping")
        .expect("send should reach the PAL");
    assert_eq!(sent, 4, "send should report the bytes the PAL accepted");
    assert_eq!(
        pal.sent_to(peer()),
        b"ping".to_vec(),
        "the peer should receive the sent bytes"
    );

    let mut buf = [0u8; 16];
    let received = view
        .recv(&socket, &mut buf)
        .expect("recv should reach the PAL");
    assert_eq!(
        &buf[..received],
        b"reply",
        "recv should return the peer's bytes"
    );
    let end = view
        .recv(&socket, &mut buf)
        .expect("recv after the script should succeed");
    assert_eq!(
        end, 0,
        "recv should report end of stream once the script is drained"
    );
}

#[test]
fn a_denied_connection_never_reaches_the_pal() {
    let pal = FakePal::new();
    pal.listen(peer(), b"");
    let view = new_sandbox(pal.clone(), Limits::default(), NetworkPolicy::default());
    let before = pal.call_count();

    let error = view
        .connect(peer())
        .expect_err("a non-allowlisted peer should be denied");
    assert_eq!(
        error.kind(),
        ErrorKind::PermissionDenied,
        "a non-allowlisted connection should report PermissionDenied"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "a denied connection must never reach the PAL"
    );
}

#[test]
fn a_foreign_socket_is_rejected_before_any_accounting() {
    let pal = FakePal::new();
    pal.listen(peer(), b"reply");
    let owner = new_sandbox(pal.clone(), Limits::default(), allow_peer());
    let socket = owner
        .connect(peer())
        .expect("the owner should connect to the allowlisted peer");
    // A zero operation budget makes quota accounting fail with `Other`, so a
    // `PermissionDenied` result proves the identity check runs first.
    let limits = Limits {
        max_operations: 0,
        ..Limits::default()
    };
    let foreign = new_sandbox(pal.clone(), limits, allow_peer());
    let before = pal.call_count();

    let send_error = foreign
        .send(&socket, b"ping")
        .expect_err("a foreign socket should not be sent on");
    assert_eq!(
        send_error.kind(),
        ErrorKind::PermissionDenied,
        "a foreign socket should report PermissionDenied from send"
    );
    let mut buf = [0u8; 4];
    let recv_error = foreign
        .recv(&socket, &mut buf)
        .expect_err("a foreign socket should not be received on");
    assert_eq!(
        recv_error.kind(),
        ErrorKind::PermissionDenied,
        "a foreign socket should report PermissionDenied from recv"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "a foreign socket must never reach the PAL"
    );
}

#[test]
fn the_socket_quota_rejects_the_next_connect_until_a_socket_drops() {
    let pal = FakePal::new();
    pal.listen(peer(), b"");
    let limits = Limits {
        max_sockets: 1,
        ..Limits::default()
    };
    let view = new_sandbox(pal, limits, allow_peer());

    let first = view
        .connect(peer())
        .expect("the first socket should fit the quota");
    let error = view
        .connect(peer())
        .expect_err("a second socket should exceed the quota");
    assert_eq!(
        error.kind(),
        ErrorKind::Other,
        "a socket quota denial should report the quota kind"
    );
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<QuotaError>()),
        Some(&QuotaError::Sockets),
        "the quota error should be the source of the returned error"
    );
    drop(first);
    view.connect(peer())
        .expect("dropping a socket should free its slot");
}

#[test]
fn an_exhausted_operation_quota_is_raised_before_the_pal_connects() {
    let pal = FakePal::new();
    pal.listen(peer(), b"");
    let limits = Limits {
        max_operations: 0,
        ..Limits::default()
    };
    let view = new_sandbox(pal.clone(), limits, allow_peer());
    let before = pal.call_count();

    let error = view
        .connect(peer())
        .expect_err("connect should fail when the operation quota is exhausted");
    assert_eq!(
        error.kind(),
        ErrorKind::Other,
        "the operation quota error should propagate"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "quota denial must not call the PAL"
    );
}

#[test]
fn a_failed_pal_connect_leaves_the_socket_quota_unchanged() {
    let pal = FakePal::new();
    let limits = Limits {
        max_sockets: 1,
        ..Limits::default()
    };
    let view = new_sandbox(pal.clone(), limits, allow_peer());
    let before = pal.call_count();

    let error = view
        .connect(peer())
        .expect_err("connect should fail when nothing listens on the peer");
    assert_eq!(
        error.kind(),
        ErrorKind::ConnectionRefused,
        "the PAL connect error kind should reach the caller unchanged"
    );
    assert_eq!(
        pal.call_count(),
        before + 1,
        "an allowed connection should reach the PAL before it fails"
    );

    pal.listen(peer(), b"");
    view.connect(peer())
        .expect("the failed connect should have released its socket slot");
}

#[test]
fn send_is_refused_by_the_operation_quota_before_the_pal() {
    let pal = FakePal::new();
    pal.listen(peer(), b"");
    let limits = Limits {
        max_operations: 1,
        ..Limits::default()
    };
    let view = new_sandbox(pal.clone(), limits, allow_peer());
    let socket = view
        .connect(peer())
        .expect("the connect should use the only operation");
    let before = pal.call_count();

    let error = view
        .send(&socket, b"ping")
        .expect_err("send should fail when the operation quota is exhausted");
    assert_eq!(
        error.kind(),
        ErrorKind::Other,
        "the operation quota error should propagate from send"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "quota denial must not call the PAL"
    );
}

#[test]
fn recv_is_refused_by_the_operation_quota_before_the_pal() {
    let pal = FakePal::new();
    pal.listen(peer(), b"reply");
    let limits = Limits {
        max_operations: 2,
        ..Limits::default()
    };
    let view = new_sandbox(pal.clone(), limits, allow_peer());
    let socket = view
        .connect(peer())
        .expect("the connect should use the first operation");
    view.send(&socket, b"ping")
        .expect("the send should use the second operation");
    let before = pal.call_count();

    let mut buf = [0u8; 4];
    let error = view
        .recv(&socket, &mut buf)
        .expect_err("recv should fail when the operation quota is exhausted");
    assert_eq!(
        error.kind(),
        ErrorKind::Other,
        "the operation quota error should propagate from recv"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "quota denial must not call the PAL"
    );
}
