//! Checks that a vCPU request the kernel refuses during a boot becomes a typed error that names the
//! request.
//!
//! The kernel refuses these requests only under conditions a test cannot easily create, so each
//! refusal is injected with a seccomp filter from sandbox-hal that denies one `ioctl` request. A
//! filter cannot be removed, so each scenario runs in a child process: the parent re-executes this
//! test binary and the ignored child test installs the filter in its own process.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use std::num::NonZeroU16;

use common::{expect_scenario, pvh_image, run_child};
use minivm_vmm::{BootConfig, Stopped, VmmError, boot_pvh};
use sandbox_hal::deny_ioctl;
use sandbox_hal::kvm::{KvmError, Request};

/// Set on each child process to the scenario that the parent asked it to run.
const SCENARIO_VARIABLE: &str = "MINIVM_VMM_FAULT_SCENARIO";

/// The `ioctl` request numbers from `<linux/kvm.h>`: `KVM_SET_REGS` is `_IOW(0xAE, 0x82,
/// struct kvm_regs)` and `KVM_SET_SREGS` is `_IOW(0xAE, 0x84, struct kvm_sregs)`, `KVM_GET_REGS`
/// is `_IOR(0xAE, 0x81, struct kvm_regs)`, and `KVM_RUN` is `_IO(0xAE, 0x80)`.
const SET_REGS: u32 = 0x4090_AE82;
const GET_REGS: u32 = 0x8090_AE81;
const SET_SREGS: u32 = 0x4138_AE84;
const RUN: u32 = 0xAE80;

/// Boots a guest whose only instruction is `hlt`, so any boot that reaches the vCPU would halt.
fn boot_halting_guest() -> Result<Stopped, VmmError> {
    boot_pvh(&pvh_image(&[0xf4], 0), &BootConfig::default())
}

/// Returns `code` as the nonzero errno that the filter returns.
fn errno(code: i32) -> NonZeroU16 {
    u16::try_from(code)
        .ok()
        .and_then(NonZeroU16::new)
        .expect("an errno should be a positive number")
}

#[test]
fn refused_set_sregs_is_reported_as_a_typed_error() {
    run_child(SCENARIO_VARIABLE, "child_refused_set_sregs", "set_sregs");
}

#[test]
fn refused_set_regs_is_reported_as_a_typed_error() {
    run_child(SCENARIO_VARIABLE, "child_refused_set_regs", "set_regs");
}

#[test]
fn refused_run_is_reported_as_a_typed_error() {
    run_child(SCENARIO_VARIABLE, "child_refused_run", "run");
}

#[test]
fn refused_register_read_after_an_exception_is_reported_as_a_typed_error() {
    run_child(SCENARIO_VARIABLE, "child_refused_get_regs", "get_regs");
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_get_regs() {
    expect_scenario(SCENARIO_VARIABLE, "get_regs");
    deny_ioctl(GET_REGS, errno(libc::EPERM)).expect("the filter should install");
    // ud2: the exception stub reports #UD, and the monitor reads the registers it left.
    let error = boot_pvh(&pvh_image(&[0x0f, 0x0b], 0), &BootConfig::default())
        .expect_err("a refused KVM_GET_REGS should fail the boot");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::GetRegs, source })
                if source.raw_os_error() == Some(libc::EPERM)
        ),
        "the refused request should be reported as GetRegs with EPERM, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_set_sregs() {
    expect_scenario(SCENARIO_VARIABLE, "set_sregs");
    deny_ioctl(SET_SREGS, errno(libc::EPERM)).expect("the filter should install");
    let error = boot_halting_guest().expect_err("a refused KVM_SET_SREGS should fail the boot");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::SetSregs, source })
                if source.raw_os_error() == Some(libc::EPERM)
        ),
        "the refused request should be reported as SetSregs with EPERM, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_set_regs() {
    expect_scenario(SCENARIO_VARIABLE, "set_regs");
    deny_ioctl(SET_REGS, errno(libc::EPERM)).expect("the filter should install");
    let error = boot_halting_guest().expect_err("a refused KVM_SET_REGS should fail the boot");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::SetRegs, source })
                if source.raw_os_error() == Some(libc::EPERM)
        ),
        "the refused request should be reported as SetRegs with EPERM, got {error:?}"
    );
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_run() {
    expect_scenario(SCENARIO_VARIABLE, "run");
    deny_ioctl(RUN, errno(libc::EINTR)).expect("the filter should install");
    let error = boot_halting_guest().expect_err("a refused KVM_RUN should fail the boot");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::Run, source })
                if source.raw_os_error() == Some(libc::EINTR)
        ),
        "the refused request should be reported as Run with EINTR, got {error:?}"
    );
}
