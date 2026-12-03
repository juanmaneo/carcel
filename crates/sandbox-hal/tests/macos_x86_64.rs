#![cfg(all(target_os = "macos", target_arch = "x86_64"))]

use sandbox_hal::hypervisor::{HvError, Register};
use sandbox_hal::{Vcpu, Vm};

// Hosts without VT-x or the hypervisor entitlement report these statuses. Any other failure
// (for example a missing entitlement, which the public API reports as an unknown code) fails
// the test instead of being skipped.
fn create_first_vm() -> Option<Vm> {
    match Vm::create() {
        Ok(vm) => Some(vm),
        Err(err @ (HvError::NoDevice | HvError::Unsupported)) => {
            eprintln!("skipping: Hypervisor.framework unavailable on this host: {err}");
            None
        }
        Err(err) => panic!("first Vm::create() failed unexpectedly: {err}"),
    }
}

// One test function: the framework allows one VM per process, and parallel tests in this
// binary would race for the slot and observe spurious `Busy` results. It covers both teardown
// paths: dropping the VM and calling `destroy`.
#[test]
fn vm_teardown_releases_the_process_slot() {
    let Some(vm) = create_first_vm() else {
        return;
    };
    assert_eq!(
        Vm::create().map(drop),
        Err(HvError::Busy),
        "a second VM must be rejected with HV_BUSY while the first is alive"
    );
    {
        let vcpu = Vcpu::create(&vm).expect("the owning thread should create a vCPU");
        vcpu.write_register(Register::Rax, 42)
            .expect("RAX should be writable");
        assert_eq!(
            vcpu.read_register(Register::Rax),
            Ok(42),
            "RAX should retain its value"
        );
        // With no guest RAM, the first instruction fetch must exit rather than run guest code.
        vcpu.run()
            .expect("the unmapped instruction fetch should cause a VM exit");
    }
    drop(vm);

    let reopened = Vm::create().expect("dropping the VM should release the process slot");
    let second_vcpu = Vcpu::create(&reopened).expect("the reopened VM should create a vCPU");
    second_vcpu
        .destroy()
        .expect("hv_vcpu_destroy should accept a live vCPU");
    reopened
        .destroy()
        .expect("hv_vm_destroy should accept a VM with no vCPUs left");

    Vm::create()
        .expect("destroying the VM should release the process slot")
        .destroy()
        .expect("hv_vm_destroy should accept a freshly created VM");
}
