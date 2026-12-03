//! Runs small 32-bit protected-mode guests on a real vCPU and checks the decoded exits.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use sandbox_hal::kvm::{Exit, Kvm};

#[test]
fn hlt_guest_exits_with_hlt() {
    let (_vm, mut vcpu) = common::boot_protected(&[0xf4]);
    let exit = vcpu.run().expect("KVM_RUN should return the HLT exit");
    assert_eq!(
        exit,
        Exit::Hlt,
        "a guest executing hlt should exit with Hlt"
    );
}

#[test]
fn port_write_guest_exits_with_the_written_byte() {
    // mov dx, 0xe9; mov al, 'H'; out dx, al; hlt
    let code = [0x66, 0xba, 0xe9, 0x00, 0xb0, b'H', 0xee, 0xf4];
    let (_vm, mut vcpu) = common::boot_protected(&code);
    let exit = vcpu.run().expect("KVM_RUN should return the OUT exit");
    assert_eq!(
        exit,
        Exit::IoOut {
            port: 0xe9,
            size: 1,
            data: vec![b'H'],
        },
        "out dx, al should exit with the port and the byte"
    );
    let exit = vcpu.run().expect("KVM_RUN should resume after the OUT");
    assert_eq!(exit, Exit::Hlt, "the guest should halt after the OUT");
}

#[test]
fn kvm_open_reports_a_usable_handle() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    drop(vm);
}
