use sandbox_run::{MountKind, PlanBuilder, ProcessPolicy, RunError};
use std::{ffi::OsString, num::NonZeroU64, path::Path};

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
fn cpu_memory_and_file_size_limits_are_optional_and_retained_in_the_plan() {
    let empty = PlanBuilder::new()
        .build()
        .expect("an empty plan should build");
    assert_eq!(
        (
            empty.max_cpu_seconds(),
            empty.max_address_space(),
            empty.max_file_size()
        ),
        (None, None, None),
        "plans should leave the host CPU, address-space, and file-size limits unchanged by default"
    );

    let mut builder = PlanBuilder::new();
    builder
        .max_cpu_seconds(NonZeroU64::new(5).expect("5 is non-zero"))
        .max_address_space(NonZeroU64::new(1 << 28).expect("256 MiB is non-zero"))
        .max_file_size(NonZeroU64::new(1 << 20).expect("1 MiB is non-zero"));
    let configured = builder
        .build()
        .expect("a plan with resource limits should build");
    assert_eq!(
        (
            configured.max_cpu_seconds().map(NonZeroU64::get),
            configured.max_address_space().map(NonZeroU64::get),
            configured.max_file_size().map(NonZeroU64::get)
        ),
        (Some(5), Some(1 << 28), Some(1 << 20)),
        "the configured CPU, address-space, and file-size limits should be retained"
    );
}

fn resource_limit_builders(value: NonZeroU64) -> [PlanBuilder; 3] {
    let mut cpu = PlanBuilder::new();
    cpu.max_cpu_seconds(value);
    let mut address_space = PlanBuilder::new();
    address_space.max_address_space(value);
    let mut file_size = PlanBuilder::new();
    file_size.max_file_size(value);
    [cpu, address_space, file_size]
}

#[test]
fn unlimited_sentinel_is_rejected_for_each_guest_resource_limit() {
    let builders = resource_limit_builders(NonZeroU64::MAX);
    for (resource, builder) in ["RLIMIT_CPU", "RLIMIT_AS", "RLIMIT_FSIZE"]
        .into_iter()
        .zip(builders)
    {
        let error = builder
            .build()
            .expect_err("Linux's unlimited sentinel must not be accepted as a finite limit");
        assert!(
            matches!(&error, RunError::InfiniteResourceLimit { resource: name } if *name == resource),
            "the rejected limit should name {resource}; got {error:?}"
        );
        let io_error = std::io::Error::from(error);
        assert_eq!(
            io_error.kind(),
            std::io::ErrorKind::InvalidInput,
            "an unlimited sentinel should be reported as invalid input"
        );
        assert_eq!(
            io_error.to_string(),
            format!("{resource} must be finite; u64::MAX means unlimited"),
            "the error should explain why the limit was rejected"
        );
    }
}

#[test]
fn largest_finite_guest_resource_limits_are_accepted() {
    let value = NonZeroU64::new(u64::MAX - 1).expect("the largest finite limit is non-zero");
    for builder in resource_limit_builders(value) {
        builder
            .build()
            .expect("the value immediately below Linux's unlimited sentinel should be accepted");
    }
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

#[test]
fn tmpfs_is_kept_in_the_plan() {
    let mut builder = PlanBuilder::new();
    builder
        .tmpfs("/tmp", NonZeroU64::new(65536).expect("65536 is non-zero"))
        .expect("a valid tmpfs target should be accepted");
    let plan = builder.build().expect("a plan with one tmpfs should build");

    let tmpfs = plan.tmpfs();
    assert_eq!(tmpfs.len(), 1, "the tmpfs should be kept in the plan");
    assert_eq!(
        tmpfs[0].target.components(),
        ["tmp"],
        "the tmpfs should be mounted at /tmp"
    );
    assert_eq!(
        tmpfs[0].max_bytes.get(),
        65536,
        "the tmpfs should keep its size limit"
    );
}

#[test]
fn tmpfs_root_target_is_rejected() {
    let error = PlanBuilder::new()
        .tmpfs("/", NonZeroU64::new(65536).expect("65536 is non-zero"))
        .map(|_| ())
        .expect_err("a tmpfs on the root must be rejected");
    assert!(
        matches!(error, RunError::ConflictingTarget { .. }),
        "a tmpfs on the root should be a conflict, got {error:?}"
    );
}

#[test]
fn tmpfs_malformed_target_is_rejected() {
    let error = PlanBuilder::new()
        .tmpfs(
            "/../tmp",
            NonZeroU64::new(65536).expect("65536 is non-zero"),
        )
        .map(|_| ())
        .expect_err("a traversal tmpfs target must be rejected");
    assert!(
        matches!(error, RunError::InvalidTarget { .. }),
        "a `..` tmpfs target should be an invalid target, got {error:?}"
    );
}

#[test]
fn tmpfs_nested_in_a_mount_is_rejected_at_build() {
    let mut builder = PlanBuilder::new();
    builder
        .bind("/host/data", "/data")
        .expect("the outer target should be accepted");
    builder
        .tmpfs(
            "/data/tmp",
            NonZeroU64::new(65536).expect("65536 is non-zero"),
        )
        .expect("the inner tmpfs is only checked when the plan is built");
    let error = builder
        .build()
        .expect_err("a tmpfs nested in a mount target must conflict");
    assert!(
        matches!(error, RunError::ConflictingTarget { .. }),
        "a tmpfs nested in a mount should be a conflict, got {error:?}"
    );
}

#[test]
fn mount_nested_in_a_tmpfs_is_rejected_at_build() {
    let mut builder = PlanBuilder::new();
    builder
        .tmpfs("/data", NonZeroU64::new(65536).expect("65536 is non-zero"))
        .expect("the outer tmpfs target should be accepted");
    builder
        .bind("/host/x", "/data/x")
        .expect("the inner bind is only checked when the plan is built");
    let error = builder
        .build()
        .expect_err("a mount nested in a tmpfs target must conflict");
    assert!(
        matches!(error, RunError::ConflictingTarget { .. }),
        "a mount nested in a tmpfs should be a conflict, got {error:?}"
    );
}

#[test]
fn processes_are_denied_by_default() {
    let plan = PlanBuilder::new()
        .build()
        .expect("an empty plan should build");
    assert_eq!(
        plan.processes(),
        ProcessPolicy::Denied,
        "a plan should deny process creation until max_processes is called"
    );
}

#[test]
fn max_processes_is_kept_in_the_plan() {
    let mut builder = PlanBuilder::new();
    builder.max_processes(NonZeroU64::new(16).expect("16 is non-zero"));
    let plan = builder
        .build()
        .expect("a plan with a process limit should build");
    assert_eq!(
        plan.processes(),
        ProcessPolicy::Limited(NonZeroU64::new(16).expect("16 is non-zero")),
        "the configured process limit should be retained"
    );
}

#[test]
fn loopback_is_disabled_by_default_and_can_be_enabled() {
    let empty = PlanBuilder::new()
        .build()
        .expect("an empty plan should build");
    assert!(!empty.loopback(), "loopback should remain down by default");

    let mut builder = PlanBuilder::new();
    builder.loopback();
    let plan = builder.build().expect("a loopback plan should build");
    assert!(
        plan.loopback(),
        "the plan should retain the loopback setting"
    );
}

#[test]
fn noexec_writable_is_off_by_default_and_can_be_enabled() {
    let empty = PlanBuilder::new()
        .build()
        .expect("an empty plan should build");
    assert!(
        !empty.noexec_writable(),
        "writable binds should allow exec by default"
    );

    let mut builder = PlanBuilder::new();
    builder.noexec_writable();
    let plan = builder
        .build()
        .expect("a noexec-writable plan should build");
    assert!(
        plan.noexec_writable(),
        "the plan should retain the noexec-writable setting"
    );
}

#[test]
fn helper_keeps_absolute_program_and_arguments() {
    let mut builder = PlanBuilder::new();
    builder
        .helper("/usr/bin/helper", ["--port".into(), "3128".into()])
        .expect("an absolute helper path should be accepted");
    let plan = builder.build().expect("a helper plan should build");
    assert_eq!(plan.helpers().len(), 1, "one helper should be retained");
    assert_eq!(
        plan.helpers()[0].program(),
        Path::new("/usr/bin/helper"),
        "the helper program should be retained"
    );
    assert_eq!(
        plan.helpers()[0].arguments(),
        ["--port", "3128"].map(OsString::from),
        "the helper arguments should be retained in order"
    );
}

#[test]
fn relative_helper_path_is_rejected() {
    let error = PlanBuilder::new()
        .helper("bin/helper", std::iter::empty())
        .expect_err("a helper program path must be absolute");
    assert!(
        matches!(error, RunError::RelativeHelper { .. }),
        "the relative path should produce RelativeHelper, got {error:?}"
    );
}
