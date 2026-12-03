//! Checks that a descriptor limit makes each KVM step of a boot fail with its typed error.
//!
//! Lowering a limit affects the whole process, so each scenario runs in a child process: the
//! parent re-executes this test binary with only its child test selected, and the child test
//! is `#[ignore]`d so that a plain `cargo test` cannot run it without its parent.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use std::fs::File;
use std::os::fd::AsRawFd;

use common::{expect_scenario, pvh_image, run_child};
use minivm_vmm::{BootConfig, VmmError, boot_pvh};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use sandbox_hal::kvm::{KvmError, Request};

/// Set on each child process to the scenario that the parent asked it to run.
const SCENARIO_VARIABLE: &str = "MINIVM_VMM_LIMIT_SCENARIO";

/// Returns the number of the lowest free descriptor. The probe is closed again before returning,
/// so that number is still the lowest free descriptor afterwards.
fn lowest_free_descriptor() -> u64 {
    let probe = File::open("/dev/null").expect("/dev/null should open");
    u64::try_from(probe.as_raw_fd()).expect("a descriptor number should be non-negative")
}

/// Sets the soft descriptor limit to `current`, keeping the hard limit, and returns the old one.
fn set_descriptor_limit(current: u64) -> Rlimit {
    let old = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(current),
            maximum: old.maximum,
        },
    )
    .expect("lowering the soft descriptor limit should succeed");
    old
}

/// Puts back a limit returned by [`set_descriptor_limit`].
///
/// The child must call this before it returns, because the coverage runtime writes its profile
/// at exit and needs a free descriptor to do so.
fn restore_descriptor_limit(old: Rlimit) {
    setrlimit(Resource::Nofile, old).expect("restoring the soft descriptor limit should succeed");
}

#[test]
fn boot_fails_with_emfile_when_opening_kvm_is_limited_to_zero_descriptors() {
    run_child(SCENARIO_VARIABLE, "child_boot_without_descriptors", "open");
}

#[test]
fn boot_fails_with_emfile_when_kvm_cannot_create_a_vm() {
    run_child(SCENARIO_VARIABLE, "child_boot_create_vm_limit", "create_vm");
}

#[test]
fn boot_fails_with_emfile_when_kvm_cannot_create_a_vcpu() {
    run_child(
        SCENARIO_VARIABLE,
        "child_boot_create_vcpu_limit",
        "create_vcpu",
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_boot_without_descriptors() {
    expect_scenario(SCENARIO_VARIABLE, "open");
    let old = set_descriptor_limit(0);
    let result = boot_pvh(&pvh_image(&[0xf4], 0), &BootConfig::default());
    restore_descriptor_limit(old);
    let error = result.expect_err("opening /dev/kvm with no descriptor limit should fail");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Open(source)) if source.raw_os_error() == Some(libc::EMFILE)
        ),
        "opening /dev/kvm with no descriptors should fail with EMFILE, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_boot_create_vm_limit() {
    expect_scenario(SCENARIO_VARIABLE, "create_vm");
    // /dev/kvm takes the lowest free descriptor, so a limit one above it leaves no room for the VM.
    let old = set_descriptor_limit(lowest_free_descriptor() + 1);
    let result = boot_pvh(&pvh_image(&[0xf4], 0), &BootConfig::default());
    restore_descriptor_limit(old);
    let error = result.expect_err("KVM_CREATE_VM should fail when no descriptor is free");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::CreateVm, source })
                if source.raw_os_error() == Some(libc::EMFILE)
        ),
        "KVM_CREATE_VM should fail with EMFILE, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_boot_create_vcpu_limit() {
    expect_scenario(SCENARIO_VARIABLE, "create_vcpu");
    // /dev/kvm and the VM take the two lowest free descriptors, so the vCPU has none left.
    let old = set_descriptor_limit(lowest_free_descriptor() + 2);
    let result = boot_pvh(&pvh_image(&[0xf4], 0), &BootConfig::default());
    restore_descriptor_limit(old);
    let error = result.expect_err("KVM_CREATE_VCPU should fail when no descriptor is free");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::CreateVcpu, source })
                if source.raw_os_error() == Some(libc::EMFILE)
        ),
        "KVM_CREATE_VCPU should fail with EMFILE, got {error:?}"
    );
}
