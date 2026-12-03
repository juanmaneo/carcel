#![cfg(all(target_os = "macos", target_arch = "x86_64"))]

use sandbox_hal::hypervisor::Register;
use sandbox_hal::{Vcpu, Vm};

#[test]
fn vm_releases_its_process_slot_on_drop() {
    let vm = Vm::create().expect("requires an entitled Intel macOS test executable with VT-x");
    assert!(
        Vm::create().is_err(),
        "a second VM must not acquire the process slot"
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
    Vm::create().expect("dropping the VM should release the process slot");
}
