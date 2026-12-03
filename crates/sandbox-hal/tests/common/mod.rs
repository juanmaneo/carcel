//! Shared guest setup for the KVM integration tests.

#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these helpers"
)]

use sandbox_hal::kvm::{Kvm, Regs, Segment, Sregs, Vcpu, Vm};

/// Guest-physical address of the first byte of guest code.
pub const CODE_GPA: u64 = 0x1000;
/// Size of the single guest RAM slot at guest-physical address 0.
pub const RAM_SIZE: usize = 0x20_0000;
/// Initial guest stack pointer, inside the RAM slot and above the code.
pub const STACK_TOP: u64 = 0x1_0000;

/// Creates a VM with one RAM slot and one vCPU, and writes `code` at [`CODE_GPA`].
///
/// The vCPU starts in 32-bit protected mode with paging off, as the PVH boot ABI requires.
/// The returned `Vm` must outlive the vCPU, because the guest runs on the memory it owns.
pub fn boot_protected(code: &[u8]) -> (Vm, Vcpu) {
    boot_with_sregs(code, &protected_mode_sregs())
}

/// Like [`boot_protected`], but starts the vCPU with the given `sregs`.
pub fn boot_with_sregs(code: &[u8], sregs: &Sregs) -> (Vm, Vcpu) {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0, RAM_SIZE)
        .expect("a 2 MiB RAM slot at guest address 0 should be accepted");
    vm.write_memory(CODE_GPA, code)
        .expect("the guest code should fit in the RAM slot");
    let mut vcpu = vm
        .create_vcpu(0)
        .expect("KVM_CREATE_VCPU for id 0 should succeed");
    vcpu.set_sregs(sregs)
        .expect("KVM_SET_SREGS should accept the given state");
    vcpu.set_regs(&entry_regs(CODE_GPA))
        .expect("KVM_SET_REGS should succeed");
    (vm, vcpu)
}

/// Returns the register state for starting at `rip` with a valid stack and EFLAGS bit 1 set.
pub fn entry_regs(rip: u64) -> Regs {
    Regs {
        rip,
        rflags: 0x2,
        rsp: STACK_TOP,
        ..Regs::default()
    }
}

/// Returns flat 32-bit protected-mode state: CR0.PE set, paging off, and flat code and data
/// segments. The IDT is empty, so an exception escalates to a triple fault.
pub fn protected_mode_sregs() -> Sregs {
    let data = Segment {
        limit: 0xffff_ffff,
        selector: 0x10,
        segment_type: 0x3,
        present: 1,
        db: 1,
        s: 1,
        g: 1,
        ..Segment::default()
    };
    Sregs {
        cs: Segment {
            limit: 0xffff_ffff,
            selector: 0x08,
            segment_type: 0xb,
            present: 1,
            db: 1,
            s: 1,
            g: 1,
            ..Segment::default()
        },
        ds: data,
        es: data,
        fs: data,
        gs: data,
        ss: data,
        tr: Segment {
            limit: 0x67,
            selector: 0x18,
            segment_type: 0xb,
            present: 1,
            ..Segment::default()
        },
        ldt: Segment {
            unusable: 1,
            ..Segment::default()
        },
        cr0: 0x11,
        ..Sregs::default()
    }
}
