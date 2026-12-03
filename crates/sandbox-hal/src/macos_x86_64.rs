//! macOS x86_64 Hypervisor.framework calls (`hv.h`, MacOSX 10.15 SDK). Design follows the
//! xhyve/bhyve split of VM object and per-thread vCPU; no code is copied.
//!
//! Unverified: the framework linking, the hypervisor entitlement, and runtime behaviour have not
//! been tested on macOS. This module has only been type-checked for `x86_64-apple-darwin` from a
//! Linux host.

#![allow(unsafe_code)] // Foreign calls into Hypervisor.framework; see the SAFETY comments.

use crate::hypervisor::{HvError, Register, check_status};
use std::io::{self, Write};
use std::marker::PhantomData;
use std::{fmt, mem};

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    fn hv_vm_create(flags: u64) -> i32;
    fn hv_vm_destroy() -> i32;
    fn hv_vcpu_create(vcpu: *mut u32, flags: u64) -> i32;
    fn hv_vcpu_destroy(vcpu: u32) -> i32;
    fn hv_vcpu_read_register(vcpu: u32, reg: u32, value: *mut u64) -> i32;
    fn hv_vcpu_write_register(vcpu: u32, reg: u32, value: u64) -> i32;
    fn hv_vcpu_run(vcpu: u32) -> i32;
}

const HV_VM_DEFAULT: u64 = 0;
const HV_VCPU_DEFAULT: u64 = 0;

/// A framework teardown call that returned a non-success status.
#[derive(Debug)]
pub struct TeardownError {
    call: &'static str,
    status: HvError,
}

impl fmt::Display for TeardownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed", self.call)
    }
}

impl std::error::Error for TeardownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.status)
    }
}

fn check_teardown(call: &'static str, status: i32) -> Result<(), TeardownError> {
    check_status(status).map_err(|code| TeardownError { call, status: code })
}

/// `Drop` cannot return an error, so a failed teardown is written to stderr instead of being
/// discarded. The write is best effort: `eprintln!` would panic if stderr fails, and a panic
/// during unwinding aborts the process, so the write result is ignored on purpose.
fn report_drop_failure(error: &TeardownError) {
    let _ = writeln!(
        io::stderr(),
        "sandbox-hal: {error} during drop: {}",
        error.status
    );
}

/// The process-wide VM (the framework allows one per task). Destroyed by [`Vm::destroy`] or on
/// drop.
#[derive(Debug)]
pub struct Vm(());

impl Vm {
    /// Creates the VM for the current process.
    ///
    /// # Errors
    ///
    /// Returns the framework status, e.g. `Busy` if a VM already exists or `NoDevice`/`Unsupported`
    /// when the host lacks VT-x support or the entitlement.
    pub fn create() -> Result<Self, HvError> {
        // SAFETY: takes one integer, touches no caller memory.
        check_status(unsafe { hv_vm_create(HV_VM_DEFAULT) })?;
        Ok(Self(()))
    }

    /// Destroys the VM and reports a failed `hv_vm_destroy` instead of discarding it.
    ///
    /// # Errors
    ///
    /// Returns [`TeardownError`] with the framework status. The VM is consumed either way, so it
    /// is never destroyed twice.
    pub fn destroy(self) -> Result<(), TeardownError> {
        // SAFETY: no arguments; `Vcpu` borrows `Vm`, so all vCPUs are already destroyed.
        let status = unsafe { hv_vm_destroy() };
        // `Drop` would call `hv_vm_destroy` a second time.
        mem::forget(self);
        check_teardown("hv_vm_destroy", status)
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: no arguments; `Vcpu` borrows `Vm`, so all vCPUs are already destroyed.
        let status = unsafe { hv_vm_destroy() };
        // Drop has no return value; `Vm::destroy` is the path that reports the failure.
        if let Err(error) = check_teardown("hv_vm_destroy", status) {
            report_drop_failure(&error);
        }
    }
}

/// A vCPU. The framework binds it to its creating thread, so it is neither `Send` nor `Sync`.
#[derive(Debug)]
pub struct Vcpu<'vm> {
    id: u32,
    _vm: PhantomData<(&'vm Vm, *const ())>,
}

impl<'vm> Vcpu<'vm> {
    /// Creates a vCPU owned by the calling thread.
    ///
    /// # Errors
    ///
    /// Returns the framework status.
    pub fn create(_vm: &'vm Vm) -> Result<Self, HvError> {
        let mut id = 0_u32;
        // SAFETY: `id` is a live, writable `u32` for the duration of the call.
        check_status(unsafe { hv_vcpu_create(&raw mut id, HV_VCPU_DEFAULT) })?;
        Ok(Self {
            id,
            _vm: PhantomData,
        })
    }

    /// Reads a register.
    ///
    /// # Errors
    ///
    /// Returns the framework status.
    pub fn read_register(&self, register: Register) -> Result<u64, HvError> {
        let mut value = 0_u64;
        // SAFETY: `value` is a live, writable `u64`; the id was returned by `hv_vcpu_create`
        // and is still valid because `self` has not been dropped.
        check_status(unsafe { hv_vcpu_read_register(self.id, register.id(), &raw mut value) })?;
        Ok(value)
    }

    /// Writes a register.
    ///
    /// # Errors
    ///
    /// Returns the framework status.
    pub fn write_register(&self, register: Register, value: u64) -> Result<(), HvError> {
        // SAFETY: integer arguments only; the vCPU id is valid while `self` lives.
        check_status(unsafe { hv_vcpu_write_register(self.id, register.id(), value) })
    }

    /// Runs the vCPU until the next VM exit.
    ///
    /// # Errors
    ///
    /// Returns the framework status.
    pub fn run(&self) -> Result<(), HvError> {
        // SAFETY: integer argument only; the vCPU id is valid while `self` lives.
        check_status(unsafe { hv_vcpu_run(self.id) })
    }

    /// Destroys the vCPU and reports a failed `hv_vcpu_destroy` instead of discarding it.
    ///
    /// # Errors
    ///
    /// Returns [`TeardownError`] with the framework status. The vCPU is consumed either way, so
    /// it is never destroyed twice.
    pub fn destroy(self) -> Result<(), TeardownError> {
        // SAFETY: integer argument; `Vcpu` is `!Send`, so this runs on the owning thread.
        let status = unsafe { hv_vcpu_destroy(self.id) };
        // `Drop` would call `hv_vcpu_destroy` a second time.
        mem::forget(self);
        check_teardown("hv_vcpu_destroy", status)
    }
}

impl Drop for Vcpu<'_> {
    fn drop(&mut self) {
        // SAFETY: integer argument; `Vcpu` is `!Send`, so this runs on the owning thread.
        let status = unsafe { hv_vcpu_destroy(self.id) };
        // Drop has no return value; `Vcpu::destroy` is the path that reports the failure.
        if let Err(error) = check_teardown("hv_vcpu_destroy", status) {
            report_drop_failure(&error);
        }
    }
}
