//! Checks that a KVM request the kernel refuses becomes a typed [`KvmError::Ioctl`] that names the
//! request.
//!
//! The kernel only refuses requests that are legitimate but fail at run time, so each refusal is
//! injected with a seccomp filter that denies one `ioctl` request with `EPERM` or `EINTR`. A
//! filter cannot be removed, so each scenario re-executes this test binary and the ignored child
//! test installs the filter in its own process.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::num::NonZeroU16;
use std::process::Command;

use sandbox_hal::deny_ioctl;
use sandbox_hal::kvm::{Kvm, KvmError, Request};

/// Set on each child process to the scenario that the parent asked it to run.
const SCENARIO_VARIABLE: &str = "CARCEL_HAL_KVM_FAULT";

/// The `ioctl` request numbers from `<linux/kvm.h>`: `KVM_GET_API_VERSION` is `_IO(0xAE, 0x00)`
/// and `KVM_GET_VCPU_MMAP_SIZE` is `_IO(0xAE, 0x04)`.
const GET_API_VERSION: u32 = 0xAE00;
const GET_VCPU_MMAP_SIZE: u32 = 0xAE04;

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

/// The errno the filter returns. `EPERM` is 1, so the value is never zero.
fn eperm_errno() -> NonZeroU16 {
    u16::try_from(libc::EPERM)
        .ok()
        .and_then(NonZeroU16::new)
        .expect("EPERM should be a positive errno")
}

#[test]
fn refused_api_version_query_is_reported_as_a_typed_error() {
    run_child("child_refused_api_version", "api_version_eperm");
}

#[test]
fn refused_vcpu_mmap_size_query_is_reported_as_a_typed_error() {
    run_child("child_refused_vcpu_mmap_size", "vcpu_mmap_size_eperm");
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_api_version() {
    expect_scenario("api_version_eperm");
    deny_ioctl(GET_API_VERSION, eperm_errno()).expect("the filter should install");
    let error = Kvm::open().expect_err("a refused API version query should fail the open");
    assert!(
        matches!(
            &error,
            KvmError::Ioctl { request: Request::ApiVersion, source }
                if source.raw_os_error() == Some(libc::EPERM)
        ),
        "the refused query should be reported as ApiVersion with EPERM, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_vcpu_mmap_size() {
    expect_scenario("vcpu_mmap_size_eperm");
    deny_ioctl(GET_VCPU_MMAP_SIZE, eperm_errno()).expect("the filter should install");
    let error = Kvm::open().expect_err("a refused mmap size query should fail the open");
    assert!(
        matches!(
            &error,
            KvmError::Ioctl { request: Request::VcpuMmapSize, source }
                if source.raw_os_error() == Some(libc::EPERM)
        ),
        "the refused query should be reported as VcpuMmapSize with EPERM, got {error:?}"
    );
}
