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
fn socket_permits_enforce_the_limit_and_release_on_drop() {
    let quota = Quota::default();
    let limits = Limits {
        max_sockets: 1,
        ..Limits::default()
    };
    let permit = quota
        .acquire_socket(&limits)
        .expect("the first socket should be allowed");

    assert_eq!(
        quota
            .acquire_socket(&limits)
            .expect_err("a second socket should exceed the limit"),
        QuotaError::Sockets,
        "a second socket should report the socket quota"
    );

    drop(permit);
    let replacement = quota
        .acquire_socket(&limits)
        .expect("dropping a socket permit should release its slot");
    drop(replacement);
}

#[test]
fn socket_permits_do_not_consume_open_handle_slots() {
    let quota = Quota::default();
    let limits = Limits {
        max_open_handles: 1,
        max_sockets: 1,
        ..Limits::default()
    };
    let socket = quota
        .acquire_socket(&limits)
        .expect("the socket should be allowed");
    let handle = quota
        .acquire_handle(&limits)
        .expect("a socket should not use up the file handle slot");
    drop((socket, handle));
}

#[test]
fn default_limits_allow_sixty_four_sockets() {
    assert_eq!(
        Limits::default().max_sockets,
        64,
        "the default socket limit should be 64"
    );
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
        .reserve_write(3, &limits)
        .expect("bytes below the write limit should be reserved")
        .commit(3)
        .expect("the accepted bytes should be charged");
    quota
        .reserve_write(1, &limits)
        .expect("the exact write limit should be reserved")
        .commit(1)
        .expect("the exact write limit should be charged");
    assert_eq!(
        quota
            .reserve_write(1, &limits)
            .expect_err("writing beyond the configured limit should fail"),
        QuotaError::Written,
    );
}

#[test]
fn rejected_reservation_leaves_the_total_unchanged() {
    let limits = Limits {
        max_bytes_written: 4,
        ..Limits::default()
    };
    let quota = Quota::default();

    quota
        .reserve_write(3, &limits)
        .expect("bytes below the write limit should be reserved")
        .commit(3)
        .expect("the accepted bytes should be charged");
    assert_eq!(
        quota
            .reserve_write(2, &limits)
            .expect_err("a reservation that crosses the limit should fail"),
        QuotaError::Written,
    );
    quota
        .reserve_write(1, &limits)
        .expect("the rejected reservation should not have consumed any budget")
        .commit(1)
        .expect("the remaining byte should be charged");
}

#[test]
fn dropping_a_reservation_charges_nothing() {
    let limits = Limits {
        max_bytes_written: 4,
        ..Limits::default()
    };
    let quota = Quota::default();

    let reservation = quota
        .reserve_write(4, &limits)
        .expect("the whole budget should be reservable");
    drop(reservation);

    quota
        .reserve_write(4, &limits)
        .expect("a dropped reservation should leave the whole budget free")
        .commit(4)
        .expect("the full budget should be charged after the drop");
}

#[test]
fn a_short_commit_charges_only_the_accepted_bytes() {
    let limits = Limits {
        max_bytes_written: 4,
        ..Limits::default()
    };
    let quota = Quota::default();

    quota
        .reserve_write(4, &limits)
        .expect("the whole budget should be reservable")
        .commit(1)
        .expect("a short write should be charged for the accepted byte only");
    quota
        .reserve_write(3, &limits)
        .expect("the three unaccepted bytes should still be available")
        .commit(3)
        .expect("the remaining budget should be charged");
    assert_eq!(
        quota
            .reserve_write(1, &limits)
            .expect_err("the budget should now be exhausted"),
        QuotaError::Written,
    );
}

#[test]
fn overreported_commit_is_rejected_and_charges_nothing() {
    let limits = Limits {
        max_bytes_written: 4,
        ..Limits::default()
    };
    let quota = Quota::default();

    let reservation = quota
        .reserve_write(3, &limits)
        .expect("three bytes should be reservable");
    assert_eq!(
        reservation
            .commit(4)
            .expect_err("accepting more bytes than were reserved should fail"),
        QuotaError::Overreport {
            requested: 3,
            accepted: 4,
        },
        "the error should report both the reserved and the accepted byte counts"
    );
    quota
        .reserve_write(4, &limits)
        .expect("the rejected commit should not have consumed any budget")
        .commit(4)
        .expect("the full budget should be charged");
}

#[test]
fn written_total_at_the_limit_rejects_further_bytes_without_overflow() {
    let limits = Limits {
        max_bytes_written: u64::MAX,
        ..Limits::default()
    };
    let quota = Quota::default();

    quota
        .reserve_write(u64::MAX, &limits)
        .expect("the largest representable reservation should fit the limit")
        .commit(u64::MAX)
        .expect("the largest representable charge should be accepted");
    assert_eq!(
        quota
            .reserve_write(1, &limits)
            .expect_err("a byte past u64::MAX should be rejected rather than wrap"),
        QuotaError::Written,
    );
}

#[test]
fn lowering_the_limit_below_the_total_rejects_later_writes() {
    let quota = Quota::default();
    let large = Limits {
        max_bytes_written: 10,
        ..Limits::default()
    };
    quota
        .reserve_write(6, &large)
        .expect("six bytes should fit the first limit")
        .commit(6)
        .expect("six bytes should be charged");

    let small = Limits {
        max_bytes_written: 4,
        ..Limits::default()
    };
    quota
        .reserve_write(0, &small)
        .expect("an empty reservation should still fit when the budget is spent")
        .commit(0)
        .expect("an empty commit should charge nothing");
    assert_eq!(
        quota
            .reserve_write(1, &small)
            .expect_err("a limit below the charged total should leave no budget"),
        QuotaError::Written,
    );
}

#[test]
fn quota_errors_convert_to_io_errors_that_keep_the_typed_source() {
    let cases = [
        (QuotaError::Operations, ErrorKind::Other),
        (QuotaError::OpenHandles, ErrorKind::Other),
        (QuotaError::Sockets, ErrorKind::Other),
        (QuotaError::FileSize, ErrorKind::FileTooLarge),
        (QuotaError::Written, ErrorKind::StorageFull),
        (
            QuotaError::Overreport {
                requested: 1,
                accepted: 2,
            },
            ErrorKind::InvalidData,
        ),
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
