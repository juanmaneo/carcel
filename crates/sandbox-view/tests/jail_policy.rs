use sandbox_fake_pal::FakePal;
use sandbox_jail::{Limits, NetworkPolicy, SleepPolicy};
use sandbox_types::{Credentials, VirtualGid, VirtualUid};
use sandbox_view::Sandbox;
use std::{io::ErrorKind, net::SocketAddr, time::Duration};

fn credentials() -> Credentials {
    Credentials {
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
    }
}

fn sandbox(pal: FakePal) -> Sandbox<FakePal> {
    Sandbox::new(pal, credentials(), Limits::default()).expect("sandbox root")
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("socket address fixture")
}

#[test]
fn a_default_sandbox_denies_every_connection_without_calling_the_pal() {
    let pal = FakePal::new();
    let sandbox = sandbox(pal.clone());
    // Construction opens the root handle through the PAL; only calls made after it count.
    let before = pal.call_count();

    let error = sandbox
        .connect(addr("127.0.0.1:8080"))
        .expect_err("a default sandbox should deny network access");

    assert_eq!(
        error.kind(),
        ErrorKind::PermissionDenied,
        "a denied connection should report PermissionDenied"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "a denied connection must never reach the PAL"
    );
}

#[test]
fn an_allowlisted_destination_is_accepted_and_others_are_denied() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:8080"), b"");
    let network = NetworkPolicy::default().allow(addr("127.0.0.1:8080"));
    let sandbox = sandbox(pal.clone()).with_network(network);
    let before = pal.call_count();

    sandbox
        .connect(addr("127.0.0.1:8080"))
        .expect("the allowlisted destination should be accepted");
    assert_eq!(
        pal.call_count(),
        before + 1,
        "an allowed connection should reach the PAL exactly once"
    );
    let error = sandbox
        .connect(addr("127.0.0.1:8081"))
        .expect_err("a different port should not match the allowlist");
    assert_eq!(
        error.kind(),
        ErrorKind::PermissionDenied,
        "a non-allowlisted destination should report PermissionDenied"
    );
    assert_eq!(
        pal.call_count(),
        before + 1,
        "a denied connection must never reach the PAL"
    );
}

#[test]
fn sleeps_within_the_limit_reach_the_pal_and_longer_sleeps_do_not() {
    let pal = FakePal::new();
    let sandbox = sandbox(pal.clone()).with_sleep(SleepPolicy::new(Duration::from_millis(5)));

    let before = pal.call_count();
    sandbox
        .sleep(Duration::from_millis(5))
        .expect("a sleep equal to the limit should be permitted");
    assert_eq!(
        pal.call_count(),
        before + 1,
        "a permitted sleep should reach the PAL exactly once"
    );

    let error = sandbox
        .sleep(Duration::from_millis(6))
        .expect_err("a sleep above the limit should be denied");
    assert_eq!(
        error.kind(),
        ErrorKind::PermissionDenied,
        "an over-limit sleep should report PermissionDenied"
    );
    assert_eq!(
        pal.call_count(),
        before + 1,
        "a denied sleep must never reach the PAL"
    );
}

#[test]
fn a_default_sandbox_refuses_any_nonzero_sleep() {
    let sandbox = sandbox(FakePal::new());

    sandbox
        .sleep(Duration::ZERO)
        .expect("a zero-length sleep should be permitted by default");
    sandbox
        .sleep(Duration::from_nanos(1))
        .expect_err("a default sandbox should refuse any nonzero sleep");
}

#[test]
fn exhausted_operation_quota_denies_sleep_before_the_pal() {
    let pal = FakePal::new();
    let limits = Limits {
        max_operations: 0,
        ..Limits::default()
    };
    let sandbox = Sandbox::new(pal.clone(), credentials(), limits).expect("sandbox root");
    let before = pal.call_count();

    let error = sandbox
        .sleep(Duration::ZERO)
        .expect_err("sleep should fail when the operation quota is exhausted");
    assert_eq!(
        error.kind(),
        ErrorKind::Other,
        "the quota error should propagate"
    );
    assert_eq!(
        pal.call_count(),
        before,
        "quota denial must not call the PAL"
    );
}

#[test]
fn network_checks_consume_the_operation_quota() {
    let pal = FakePal::new();
    pal.listen(addr("127.0.0.1:9"), b"");
    let limits = Limits {
        max_operations: 1,
        ..Limits::default()
    };
    let sandbox = Sandbox::new(pal, credentials(), limits)
        .expect("sandbox root")
        .with_network(NetworkPolicy::default().allow(addr("127.0.0.1:9")));

    sandbox
        .connect(addr("127.0.0.1:9"))
        .expect("the first operation should be within the quota");
    let error = sandbox
        .connect(addr("127.0.0.1:9"))
        .expect_err("the second operation should exceed the quota");
    assert_eq!(
        error.kind(),
        ErrorKind::Other,
        "an operation-quota denial should report the quota kind"
    );
}
