use sandbox_jail::{Limits, Quota, QuotaError};
use std::io::{self, ErrorKind};

fn source_of(error: io::Error) -> QuotaError {
    let source = error
        .into_inner()
        .expect("a quota error should carry its typed source");
    *source
        .downcast::<QuotaError>()
        .expect("the source should be a QuotaError")
}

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
            .expect_err("the operation after the limit should fail"),
        QuotaError::Operations,
        "the third operation should report the operation quota"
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
            .expect_err("a second open handle should exceed the limit"),
        QuotaError::OpenHandles,
        "a second handle should report the open-handle quota"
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
            .expect_err("a file larger than the configured limit should fail"),
        QuotaError::FileSize,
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
            .expect_err("writing beyond the configured limit should fail"),
        QuotaError::Written,
    );
}

#[test]
fn rejected_write_charge_leaves_the_total_unchanged() {
    let limits = Limits {
        max_bytes_written: 4,
        ..Limits::default()
    };
    let quota = Quota::default();

    quota
        .charge_written(3, &limits)
        .expect("bytes below the write limit should be charged");
    assert_eq!(
        quota
            .charge_written(2, &limits)
            .expect_err("a charge that crosses the limit should fail"),
        QuotaError::Written,
    );
    quota
        .charge_written(1, &limits)
        .expect("the rejected charge should not have consumed any budget");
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
            .expect_err("adding past u64::MAX should fail rather than wrap"),
        QuotaError::Written,
    );
}

#[test]
fn quota_errors_convert_to_io_errors_that_keep_the_typed_source() {
    let cases = [
        (QuotaError::Operations, ErrorKind::Other),
        (QuotaError::OpenHandles, ErrorKind::Other),
        (QuotaError::FileSize, ErrorKind::FileTooLarge),
        (QuotaError::Written, ErrorKind::StorageFull),
    ];
    for (error, kind) in cases {
        let converted = io::Error::from(error);
        assert_eq!(converted.kind(), kind, "{error:?} should map to {kind:?}");
        assert_eq!(
            source_of(converted),
            error,
            "{error:?} should keep itself as the source"
        );
    }
}
