//! Decodes the less common vCPU exits: port reads, triple faults, MMIO, and register access.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use sandbox_hal::kvm::{Exit, KvmError, Sregs};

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
            size: 1,
            count: 1
        },
        "in al, dx should exit as a one-byte read of port 0x60"
    );
}

#[test]
fn supplied_port_read_data_reaches_the_guest_register() {
    // mov dx, 0x60; in al, dx; hlt
    let code = [0x66, 0xba, 0x60, 0x00, 0xec, 0xf4];
    let (_vm, mut vcpu) = common::boot_protected(&code);
    vcpu.run().expect("KVM_RUN should return the IN exit");
    let exit = vcpu
        .resume(Some(&[0x5a]))
        .expect("one byte satisfies a one-byte read, and the guest should reach hlt");
    assert_eq!(exit, Exit::Hlt, "the guest should continue to its hlt");
    let rax = vcpu.regs().expect("registers should be readable").rax;
    assert_eq!(
        rax & 0xff,
        0x5a,
        "al should hold the byte the host supplied for the read"
    );
}

#[test]
fn port_read_data_of_the_wrong_length_stops_before_the_guest_runs() {
    // mov dx, 0x60; in al, dx; hlt
    let code = [0x66, 0xba, 0x60, 0x00, 0xec, 0xf4];
    let (_vm, mut vcpu) = common::boot_protected(&code);
    vcpu.run().expect("KVM_RUN should return the IN exit");
    let error = vcpu
        .resume(Some(&[1, 2]))
        .expect_err("two bytes cannot satisfy a one-byte read");
    assert!(
        matches!(
            error,
            KvmError::IoInLength {
                expected: 1,
                found: 2
            }
        ),
        "the mismatch should be reported before the guest runs, got {error:?}"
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
        Exit::MmioRead {
            address: 0xf000_0000,
            len: 1
        },
        "a read outside RAM should exit as a one-byte MMIO read at its address"
    );
}

#[test]
fn write_to_unmapped_guest_address_exits_as_mmio_with_its_data() {
    // mov eax, 0x11223344; mov [0xf0000000], eax
    let code = [
        0xb8, 0x44, 0x33, 0x22, 0x11, 0xa3, 0x00, 0x00, 0x00, 0xf0, 0xf4,
    ];
    let (_vm, mut vcpu) = common::boot_protected(&code);
    let exit = vcpu.run().expect("KVM_RUN should return the MMIO exit");
    assert_eq!(
        exit,
        Exit::MmioWrite {
            address: 0xf000_0000,
            data: vec![0x44, 0x33, 0x22, 0x11],
        },
        "a write outside RAM should exit as an MMIO write carrying the stored bytes"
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

#[test]
fn cr3_beyond_physical_address_width_fails_entry() {
    // Paging with CR3 bit 52 set is accepted by KVM_SET_SREGS, but the hardware rejects the
    // guest state on VM entry, which KVM reports as a failed entry. The reason value is
    // host-specific, so only the variant is asserted.
    let sregs = Sregs {
        cr0: 0x8000_0011,
        cr3: 1 << 52,
        cr4: 0x20,
        ..common::protected_mode_sregs()
    };
    let (_vm, mut vcpu) = common::boot_with_sregs(&[0xf4], &sregs);
    let exit = vcpu.run().expect("KVM_RUN should report the failed entry");
    assert!(
        matches!(exit, Exit::FailEntry { .. }),
        "a rejected guest state should exit with FailEntry, got {exit:?}"
    );
}

#[test]
fn fetch_outside_guest_memory_exits_with_emulation_internal_error() {
    /// `KVM_INTERNAL_ERROR_EMULATION` from `<linux/kvm.h>`: KVM could not emulate an instruction.
    const KVM_INTERNAL_ERROR_EMULATION: u32 = 1;
    let (_vm, mut vcpu) = common::boot_protected(&[0xf4]);
    vcpu.set_regs(&common::entry_regs(0x40_0000))
        .expect("KVM_SET_REGS should accept a rip outside guest RAM");
    let exit = vcpu
        .run()
        .expect("KVM_RUN should report the internal error");
    assert_eq!(
        exit,
        Exit::InternalError {
            suberror: KVM_INTERNAL_ERROR_EMULATION
        },
        "fetching from unmapped guest memory should exit with an emulation internal error"
    );
}
