use sandbox_run::{PlanBuilder, RunError};
use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

#[test]
fn unsupported_is_reported_as_unsupported_io_error() {
    let io_error = io::Error::from(RunError::Unsupported);

    assert_eq!(
        io_error.kind(),
        io::ErrorKind::Unsupported,
        "a refused launch must surface as an Unsupported error"
    );
    assert!(
        io_error.to_string().contains("refusing to run unjailed"),
        "the message should say the command was refused; got `{io_error}`"
    );
}

#[test]
fn launch_failure_keeps_kind_and_cause() {
    let io_error = io::Error::from(RunError::Launch {
        source: io::Error::new(io::ErrorKind::NotFound, "no such program"),
    });

    assert_eq!(
        io_error.kind(),
        io::ErrorKind::NotFound,
        "the kind of the cause must be kept"
    );
    assert_eq!(
        io_error.to_string(),
        "could not start the namespace launcher: no such program",
        "the context and the cause must both reach the message"
    );
}

#[test]
fn guest_start_failure_keeps_kind_and_cause() {
    let io_error = io::Error::from(RunError::GuestStart {
        source: io::Error::new(io::ErrorKind::PermissionDenied, "not executable"),
    });

    assert_eq!(
        io_error.kind(),
        io::ErrorKind::PermissionDenied,
        "the kind of the cause must be kept"
    );
    assert_eq!(
        io_error.to_string(),
        "could not start the guest: not executable",
        "the context and the cause must both reach the message"
    );
}

#[test]
fn syscall_failure_names_the_step_and_keeps_the_cause() {
    let io_error = io::Error::from(RunError::Syscall {
        context: "pivot into the new root",
        source: io::Error::new(io::ErrorKind::InvalidInput, "invalid argument"),
    });

    assert_eq!(
        io_error.kind(),
        io::ErrorKind::InvalidInput,
        "the kind of the failing call must be kept"
    );
    assert_eq!(
        io_error.to_string(),
        "pivot into the new root: invalid argument",
        "the failing step and its cause must both reach the message"
    );
}

#[test]
fn invalid_mount_target_is_reported_with_its_path() {
    let error = PlanBuilder::new()
        .bind("/tmp", "/..")
        .expect_err("a target with a parent component should be rejected");
    let io_error = io::Error::from(error);

    assert_eq!(
        io_error.kind(),
        io::ErrorKind::InvalidInput,
        "an invalid target is a caller error"
    );
    assert!(
        io_error
            .to_string()
            .starts_with("invalid mount target `/..`: "),
        "the message should name the rejected target; got `{io_error}`"
    );
}

#[test]
fn root_mount_target_is_rejected_as_conflicting() {
    let error = PlanBuilder::new()
        .bind("/tmp", "/")
        .expect_err("the root should not be a mount target");

    assert_eq!(
        io::Error::from(error).to_string(),
        "mount target `/` conflicts with another mount",
        "binding the root must be reported as a conflict"
    );
}

#[test]
fn nested_mount_targets_are_rejected_at_build() {
    let mut builder = PlanBuilder::new();
    builder
        .bind("/tmp", "/data")
        .expect("the outer target should be accepted");
    builder
        .bind("/tmp", "/data/nested")
        .expect("the nested target should be accepted until the plan is built");
    let error = builder
        .build()
        .expect_err("a target nested in another target should be rejected when building");

    let io_error = io::Error::from(error);
    assert_eq!(
        io_error.kind(),
        io::ErrorKind::InvalidInput,
        "a conflicting plan is a caller error"
    );
    assert!(
        io_error
            .to_string()
            .contains("conflicts with another mount"),
        "the message should report the conflict; got `{io_error}`"
    );
}

#[test]
fn relative_helper_is_reported_as_invalid_input() {
    let error = io::Error::from(RunError::RelativeHelper {
        program: PathBuf::from("bin/helper"),
    });
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidInput,
        "a relative helper path is a caller input error"
    );
    assert!(
        error.to_string().contains("must be an absolute path"),
        "the message should explain the rejected helper path; got `{error}`"
    );
}

#[test]
fn helper_start_keeps_the_cause_kind() {
    let error = io::Error::from(RunError::HelperStart {
        program: PathBuf::from("/bin/helper"),
        source: io::Error::new(io::ErrorKind::NotFound, "missing executable"),
    });
    assert_eq!(
        error.kind(),
        io::ErrorKind::NotFound,
        "helper startup should retain the operating-system error kind"
    );
    assert!(
        error.to_string().contains("missing executable"),
        "the helper error should preserve its cause; got `{error}`"
    );
}

#[test]
fn helper_not_ready_is_unexpected_eof() {
    let error = io::Error::from(RunError::HelperNotReady {
        program: PathBuf::from("/bin/helper"),
    });
    assert_eq!(
        error.kind(),
        io::ErrorKind::UnexpectedEof,
        "a helper that does not become ready is an unexpected EOF"
    );
}

#[test]
fn helper_failure_is_reported_as_other() {
    let status = failing_status();
    assert_eq!(
        status.code(),
        Some(3),
        "the fixture should exit with code 3"
    );
    let error = io::Error::from(RunError::HelperFailed {
        program: PathBuf::from("/bin/helper"),
        status,
    });
    assert_eq!(
        error.kind(),
        io::ErrorKind::Other,
        "a non-zero helper status should be an Other error"
    );
    assert!(
        error.to_string().contains("exit status: 3"),
        "the helper's exit status should reach the message; got `{error}`"
    );
}

#[test]
fn guest_and_helper_failures_keep_both_causes() {
    let error = io::Error::from(RunError::GuestAndHelper {
        guest: Box::new(RunError::GuestStart {
            source: io::Error::new(io::ErrorKind::NotFound, "missing guest"),
        }),
        helper: Box::new(RunError::HelperFailed {
            program: PathBuf::from("/bin/helper"),
            status: failing_status(),
        }),
    });
    assert_eq!(
        error.kind(),
        io::ErrorKind::Other,
        "two simultaneous launch failures should use Other"
    );
    assert!(
        error.to_string().contains("missing guest") && error.to_string().contains("exit status: 3"),
        "both failures should reach the message; got `{error}`"
    );
}

fn failing_status() -> ExitStatus {
    Command::new(std::env::current_exe().expect("the test executable should be known"))
        .args(["--exact", "helper_exit_child", "--ignored", "--nocapture"])
        .status()
        .expect("the status fixture should start")
}

#[test]
#[ignore = "started by error conversion tests to obtain a portable non-zero ExitStatus"]
fn helper_exit_child() {
    std::process::exit(3);
}
