//! Checks that host resource limits make the kernel refuse KVM requests with typed errors.
//!
//! Lowering a limit affects the whole process, so each scenario runs in a child process: the
//! parent re-executes this test binary with only its child test selected, and the child test
//! is `#[ignore]`d so that a plain `cargo test` cannot run it without its parent.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs::File;
use std::os::fd::AsRawFd;
use std::process::Command;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use sandbox_hal::kvm::{Kvm, KvmError, Request};

/// Set on each child process to the scenario that the parent asked it to run.
const SCENARIO_VARIABLE: &str = "SANDBOX_HAL_KVM_LIMIT_SCENARIO";

/// Runs the ignored test `child` in a new process of this test binary and asserts that it passed.
fn run_child(child: &str, scenario: &str) {
    let exe = std::env::current_exe().expect("the test binary path should be known");
    let output = Command::new(exe)
        .args([
            "--exact",
            child,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(SCENARIO_VARIABLE, scenario)
        .output()
        .expect("the test binary should start as a child process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "scenario {scenario} should pass in its child process\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the child process should run exactly its one test\nstdout:\n{stdout}"
    );
}

/// Panics unless this process was started by [`run_child`] for `scenario`.
fn expect_scenario(scenario: &str) {
    let marker = std::env::var(SCENARIO_VARIABLE)
        .expect("this test runs only as a child of its parent test, which sets the marker");
    assert_eq!(
        marker, scenario,
        "the child should run the scenario its parent asked for"
    );
}

/// Returns the number of the lowest free descriptor. The probe is closed again before returning,
/// so that number is still the lowest free descriptor afterwards.
fn lowest_free_descriptor() -> u64 {
    let probe = File::open("/dev/null").expect("/dev/null should open");
    u64::try_from(probe.as_raw_fd()).expect("a descriptor number should be non-negative")
}

/// Sets the soft descriptor limit to `current`, keeping the hard limit.
fn set_descriptor_limit(current: u64) {
    let old = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(current),
            maximum: old.maximum,
        },
    )
    .expect("lowering the soft descriptor limit should succeed");
}

#[test]
fn opening_kvm_fails_with_emfile_when_the_descriptor_limit_is_zero() {
    run_child("child_open_without_descriptors", "open");
}

#[test]
fn create_vm_fails_with_emfile_when_no_descriptor_is_free() {
    run_child("child_create_vm_without_descriptors", "create_vm");
}

#[test]
fn create_vcpu_fails_with_emfile_when_no_descriptor_is_free() {
    run_child(
        "child_create_vcpu_without_descriptors",
        "create_vcpu_emfile",
    );
}

#[test]
fn create_vcpu_fails_to_map_run_area_under_an_address_space_limit() {
    run_child(
        "child_create_vcpu_under_address_space_limit",
        "create_vcpu_map",
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_open_without_descriptors() {
    expect_scenario("open");
    let old = getrlimit(Resource::Nofile);
    set_descriptor_limit(0);
    let result = Kvm::open();
    // The coverage runtime writes its profile at exit and needs a descriptor, so the limit comes
    // back before the result is checked.
    setrlimit(Resource::Nofile, old).expect("restoring the descriptor limit should succeed");
    let error = result.expect_err("opening /dev/kvm with no descriptor limit should fail");
    assert!(
        matches!(&error, KvmError::Open(source) if source.raw_os_error() == Some(libc::EMFILE)),
        "opening /dev/kvm with no descriptors should fail with EMFILE, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_create_vm_without_descriptors() {
    expect_scenario("create_vm");
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed before the limit is lowered");
    set_descriptor_limit(lowest_free_descriptor());
    let error = kvm
        .create_vm()
        .expect_err("KVM_CREATE_VM should fail when no descriptor is free");
    assert!(
        matches!(
            &error,
            KvmError::Ioctl { request: Request::CreateVm, source }
                if source.raw_os_error() == Some(libc::EMFILE)
        ),
        "KVM_CREATE_VM should fail with EMFILE, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_create_vcpu_without_descriptors() {
    expect_scenario("create_vcpu_emfile");
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed");
    let vm = kvm
        .create_vm()
        .expect("KVM_CREATE_VM should succeed before the limit is lowered");
    set_descriptor_limit(lowest_free_descriptor());
    let error = vm
        .create_vcpu(0)
        .expect_err("KVM_CREATE_VCPU should fail when no descriptor is free");
    assert!(
        matches!(
            &error,
            KvmError::Ioctl { request: Request::CreateVcpu, source }
                if source.raw_os_error() == Some(libc::EMFILE)
        ),
        "KVM_CREATE_VCPU should fail with EMFILE, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_create_vcpu_under_address_space_limit() {
    expect_scenario("create_vcpu_map");
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed");
    let vm = kvm
        .create_vm()
        .expect("KVM_CREATE_VM should succeed before the limit is lowered");
    let old = getrlimit(Resource::As);
    setrlimit(
        Resource::As,
        Rlimit {
            current: Some(1),
            maximum: old.maximum,
        },
    )
    .expect("lowering the address-space limit should succeed");
    let result = vm.create_vcpu(0);
    // The test harness allocates after this test returns, so the old limit must come back first.
    setrlimit(Resource::As, old).expect("restoring the address-space limit should succeed");
    let error =
        result.expect_err("mapping the run area under a one-byte address-space limit should fail");
    assert!(
        matches!(&error, KvmError::Map { source, .. } if source.raw_os_error() == Some(libc::ENOMEM)),
        "mapping the run area should fail with ENOMEM, got {error:?}"
    );
}
