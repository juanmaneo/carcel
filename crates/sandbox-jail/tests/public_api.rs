use sandbox_jail::{Limits, Quota};
use std::io::ErrorKind;

#[test]
fn operation_quota_is_shared_and_enforced_at_its_limit() {
    let quota = Quota::default();
    let shared_quota = quota.clone();
    let limits = Limits {
        max_operations: 2,
        ..Limits::default()
    };

    quota
        .check_operation(&limits)
        .expect("the first operation should be allowed");
    shared_quota
        .check_operation(&limits)
        .expect("the second operation should reach, but not exceed, the limit");
    assert_eq!(
        quota
            .check_operation(&limits)
            .expect_err("the operation after the limit should fail")
            .kind(),
        ErrorKind::Other
    );
}

#[test]
fn handle_permits_enforce_the_limit_and_release_on_drop() {
    let quota = Quota::default();
    let limits = Limits {
        max_open_handles: 1,
        ..Limits::default()
    };
    let permit = quota
        .acquire_handle(&limits)
        .expect("the first handle should be allowed");

    assert_eq!(
        quota
            .acquire_handle(&limits)
            .err()
            .expect("a second open handle should exceed the limit")
            .kind(),
        ErrorKind::Other
    );

    drop(permit);
    let replacement = quota
        .acquire_handle(&limits)
        .expect("dropping a permit should release its slot");
    drop(replacement);
}

#[test]
fn file_size_and_written_byte_limits_accept_the_boundary_and_reject_overages() {
    let limits = Limits {
        max_file_size: 4,
        max_bytes_written: 4,
        ..Limits::default()
    };
    let quota = Quota::default();

    Quota::check_file_size(4, &limits).expect("the maximum file size should be allowed");
    assert_eq!(
        Quota::check_file_size(5, &limits)
            .expect_err("a file larger than the configured limit should fail")
            .kind(),
        ErrorKind::Other
    );

    quota
        .charge_written(3, &limits)
        .expect("bytes below the write limit should be charged");
    quota
        .charge_written(1, &limits)
        .expect("the exact write limit should be allowed");
    assert_eq!(
        quota
            .charge_written(1, &limits)
            .expect_err("writing beyond the configured limit should fail")
            .kind(),
        ErrorKind::Other
    );
}

#[test]
fn written_byte_overflow_is_rejected() {
    let limits = Limits {
        max_bytes_written: u64::MAX,
        ..Limits::default()
    };
    let quota = Quota::default();

    quota
        .charge_written(u64::MAX, &limits)
        .expect("the largest representable charge should fit the limit");
    assert_eq!(
        quota
            .charge_written(1, &limits)
            .expect_err("adding past u64::MAX should fail rather than wrap")
            .kind(),
        ErrorKind::Other
    );
}
