//! Decodes the less common vCPU exits: port reads, triple faults, MMIO, and register access.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use sandbox_hal::kvm::{Exit, Sregs};

/// `KVM_EXIT_MMIO` from `<linux/kvm.h>`; the wrapper reports it as [`Exit::Unknown`].
const KVM_EXIT_MMIO: u32 = 6;

#[test]
fn in_instruction_exits_with_port_and_size() {
    // mov dx, 0x60; in al, dx; hlt
    let code = [0x66, 0xba, 0x60, 0x00, 0xec, 0xf4];
    let (_vm, mut vcpu) = common::boot_protected(&code);
    let exit = vcpu.run().expect("KVM_RUN should return the IN exit");
    assert_eq!(
        exit,
        Exit::IoIn {
            port: 0x60,
            size: 1
        },
        "in al, dx should exit as a one-byte read of port 0x60"
    );
}

#[test]
fn undefined_instruction_with_empty_idt_exits_with_shutdown() {
    // ud2 raises #UD, the IDT has no gates, so delivery fails and the guest triple faults.
    let (_vm, mut vcpu) = common::boot_protected(&[0x0f, 0x0b]);
    let exit = vcpu.run().expect("KVM_RUN should return the shutdown exit");
    assert_eq!(
        exit,
        Exit::Shutdown,
        "a triple fault should exit with Shutdown"
    );
}

#[test]
fn read_from_unmapped_guest_address_exits_as_mmio() {
    // mov al, [0xf0000000]: the address is outside the RAM slot, so KVM reports MMIO.
    let (_vm, mut vcpu) = common::boot_protected(&[0xa0, 0x00, 0x00, 0x00, 0xf0]);
    let exit = vcpu.run().expect("KVM_RUN should return the MMIO exit");
    assert_eq!(
        exit,
        Exit::Unknown {
            reason: KVM_EXIT_MMIO
        },
        "an access outside RAM should exit with the MMIO reason"
    );
}

#[test]
fn register_state_round_trips_through_kvm() {
    let (_vm, mut vcpu) = common::boot_protected(&[0xf4]);
    let regs = sandbox_hal::kvm::Regs {
        rax: 0x1122_3344_5566_7788,
        rbx: 0xdead_beef,
        ..common::entry_regs(common::CODE_GPA)
    };
    vcpu.set_regs(&regs)
        .expect("KVM_SET_REGS should accept general registers");
    let read_back = vcpu.regs().expect("KVM_GET_REGS should succeed");
    assert_eq!(
        read_back, regs,
        "the registers read back should equal the registers set"
    );
    let sregs: Sregs = vcpu.sregs().expect("KVM_GET_SREGS should succeed");
    assert_eq!(
        sregs.cr0 & 1,
        1,
        "protected mode should be on after boot, got cr0 {:#x}",
        sregs.cr0
    );
}
