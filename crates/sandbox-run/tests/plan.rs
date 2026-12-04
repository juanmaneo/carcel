use sandbox_run::{MountKind, PlanBuilder, RunError};
use std::{num::NonZeroU64, path::Path};

#[test]
fn accepts_disjoint_targets_and_keeps_order_and_kinds() {
    let mut builder = PlanBuilder::new();
    builder
        .read_only_bind("/host/data", "/data")
        .expect("a valid read-only target should be accepted");
    builder
        .bind("/host/scratch", "/scratch")
        .expect("a valid writable target should be accepted");
    let plan = builder.build().expect("disjoint targets should build");

    let mounts = plan.mounts();
    assert_eq!(mounts.len(), 2, "both binds should be kept in the plan");
    assert_eq!(
        mounts[0].kind,
        MountKind::ReadOnly,
        "the first bind is read-only"
    );
    assert_eq!(mounts[0].source, Path::new("/host/data"));
    assert_eq!(
        mounts[1].kind,
        MountKind::ReadWrite,
        "the second bind is writable"
    );
    assert_eq!(mounts[1].target.components(), ["scratch"]);
}

#[test]
fn open_file_limit_is_optional_and_retained_in_the_plan() {
    let empty = PlanBuilder::new()
        .build()
        .expect("an empty plan should build");
    assert_eq!(
        empty.max_open_files(),
        None,
        "plans should leave the host file-descriptor limit unchanged by default"
    );

    let mut builder = PlanBuilder::new();
    builder.max_open_files(NonZeroU64::new(64).expect("64 is non-zero"));
    let configured = builder
        .build()
        .expect("a plan with a file-descriptor limit should build");
    assert_eq!(
        configured.max_open_files(),
        Some(NonZeroU64::new(64).expect("64 is non-zero")),
        "the configured file-descriptor limit should be retained"
    );
}

#[test]
fn empty_plan_is_valid() {
    let plan = PlanBuilder::new()
        .build()
        .expect("an empty plan should build: the root contains nothing");
    assert!(plan.mounts().is_empty(), "an empty plan has no mounts");
}

#[test]
fn root_target_is_rejected() {
    let error = PlanBuilder::new()
        .bind("/host/data", "/")
        .map(|_| ())
        .expect_err("binding onto the root must be rejected");
    assert!(
        matches!(error, RunError::ConflictingTarget { .. }),
        "binding onto the root should be a conflict, got {error:?}"
    );
}

#[test]
fn malformed_target_is_rejected() {
    let error = PlanBuilder::new()
        .read_only_bind("/host/data", "/data/../escape")
        .map(|_| ())
        .expect_err("a traversal target must be rejected");
    assert!(
        matches!(error, RunError::InvalidTarget { .. }),
        "a `..` target should be an invalid target, got {error:?}"
    );
}

#[test]
fn nested_target_is_rejected_at_build() {
    let mut builder = PlanBuilder::new();
    builder
        .bind("/host/data", "/data")
        .expect("the outer target should be accepted");
    builder
        .bind("/host/nested", "/data/nested")
        .expect("the inner target is only checked when the plan is built");
    let error = builder
        .build()
        .expect_err("an inner target nested in an outer one must conflict");
    assert!(
        matches!(error, RunError::ConflictingTarget { ref target } if target == "data/nested"),
        "the conflict should name the nested target, got {error:?}"
    );
}

#[test]
fn duplicate_target_is_rejected_at_build() {
    let mut builder = PlanBuilder::new();
    builder
        .bind("/host/one", "/data")
        .expect("the first target should be accepted");
    builder
        .read_only_bind("/host/two", "/data")
        .expect("the duplicate is only checked when the plan is built");
    let error = builder
        .build()
        .expect_err("two binds at the same target must conflict");
    assert!(
        matches!(error, RunError::ConflictingTarget { .. }),
        "a duplicate target should be a conflict, got {error:?}"
    );
}

#[test]
fn conflicting_target_error_converts_to_invalid_input() {
    let error: std::io::Error = RunError::ConflictingTarget {
        target: "data".to_owned(),
    }
    .into();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::InvalidInput,
        "a conflicting target is a caller input error"
    );
}

#[test]
fn syscall_error_keeps_the_os_error_kind() {
    let error: std::io::Error = RunError::Syscall {
        context: "bind a host directory",
        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    }
    .into();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "a syscall failure should keep the kind of its OS error"
    );
}
