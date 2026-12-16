//! Injects external interrupts into real guests that install their own IDT, and checks the
//! refusals of the interrupt-controller requests.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use sandbox_hal::kvm::{Dtable, Exit, Kvm, KvmError, Request};

/// Guest-physical address of the IDT that the test guest loads.
const IDT_GPA: u64 = 0x2000;
/// The vector the test injects.
const VECTOR: u8 = 0x30;
/// Guest-physical address of the GDT that the test guest loads.
const GDT_GPA: u64 = 0x3000;
/// Null, flat 32-bit ring-0 code, and flat 32-bit ring-0 data descriptors. Delivering an
/// interrupt loads the gate's code selector from the GDT, so the guest needs a real one.
const GDT: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, //
    0xff, 0xff, 0, 0, 0, 0x9b, 0xcf, 0, //
    0xff, 0xff, 0, 0, 0, 0x93, 0xcf, 0, //
];
/// Guest-physical address of the interrupt handler.
const HANDLER_GPA: u32 = 0x1100;

fn out_exit(byte: u8) -> Exit {
    Exit::IoOut {
        port: 0xe9,
        size: 1,
        data: vec![byte],
    }
}

/// Starts a guest at `CODE_GPA` with an IDT whose gate for [`VECTOR`] points at a handler that
/// writes `I` to port `0xe9` and returns.
fn boot_with_handler(code: &[u8]) -> (sandbox_hal::kvm::Vm, sandbox_hal::kvm::Vcpu) {
    let mut sregs = common::protected_mode_sregs();
    sregs.idt = Dtable {
        base: IDT_GPA,
        limit: u16::from(VECTOR) * 8 + 7,
        padding: [0; 3],
    };
    sregs.gdt = Dtable {
        base: GDT_GPA,
        limit: 23,
        padding: [0; 3],
    };
    let (mut vm, vcpu) = common::boot_with_sregs(code, &sregs);
    vm.write_memory(GDT_GPA, &GDT)
        .expect("the GDT should fit in guest RAM");
    // A 32-bit interrupt gate: offset low, selector 0x08, reserved, present ring-0 gate, offset
    // high.
    let mut gate = Vec::new();
    gate.extend_from_slice(
        &u16::try_from(HANDLER_GPA & 0xffff)
            .expect("low half")
            .to_le_bytes(),
    );
    gate.extend_from_slice(&[0x08, 0x00, 0x00, 0x8e, 0x00, 0x00]);
    vm.write_memory(IDT_GPA + u64::from(VECTOR) * 8, &gate)
        .expect("the gate should fit in guest RAM");
    let handler = [
        0x66, 0xba, 0xe9, 0x00, // mov dx, 0xe9
        0xb0, b'I', // mov al, 'I'
        0xee, // out dx, al
        0xcf, // iretd
    ];
    vm.write_memory(u64::from(HANDLER_GPA), &handler)
        .expect("the handler should fit in guest RAM");
    (vm, vcpu)
}

#[test]
fn injected_interrupt_runs_the_guest_handler_and_resumes_after_the_hlt() {
    let code = [
        0xfb, // sti
        0xf4, // hlt
        0x66, 0xba, 0xe9, 0x00, // mov dx, 0xe9
        0xb0, b'D', // mov al, 'D'
        0xee, // out dx, al
        0xf4, // hlt
    ];
    let (_vm, mut vcpu) = boot_with_handler(&code);
    assert_eq!(
        vcpu.run().expect("the guest should reach its first hlt"),
        Exit::Hlt,
        "the guest should idle in hlt until an interrupt arrives"
    );
    assert!(
        vcpu.ready_for_interrupt(),
        "a guest halted with interrupts enabled should be ready for an interrupt"
    );
    vcpu.inject_interrupt(VECTOR)
        .expect("the interrupt should be queued");
    assert_eq!(
        vcpu.run().expect("the handler should run"),
        out_exit(b'I'),
        "the injected vector should enter the guest's handler"
    );
    assert_eq!(
        vcpu.run()
            .expect("the guest should continue after the iret"),
        out_exit(b'D'),
        "the handler should return to the instruction after the hlt"
    );
    assert_eq!(
        vcpu.run().expect("the guest should halt again"),
        Exit::Hlt,
        "the guest should reach its last hlt"
    );
}

#[test]
fn fresh_vcpu_is_not_ready_for_an_interrupt() {
    let (_vm, vcpu) = boot_with_handler(&[0xf4]);
    assert!(
        !vcpu.ready_for_interrupt(),
        "the kernel has reported nothing before the first run"
    );
}

#[test]
fn guest_with_interrupts_disabled_is_not_ready_for_an_interrupt() {
    let (_vm, mut vcpu) = boot_with_handler(&[0xfa, 0xf4]); // cli; hlt
    assert_eq!(
        vcpu.run().expect("the guest should reach its hlt"),
        Exit::Hlt,
        "the guest should halt"
    );
    assert!(
        !vcpu.ready_for_interrupt(),
        "a guest halted with interrupts disabled cannot take an interrupt"
    );
}

#[test]
fn injection_is_refused_with_enxio_when_the_kernel_has_an_interrupt_controller() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.create_irqchip()
        .expect("the in-kernel interrupt controller should be created before any vCPU");
    let mut vcpu = vm.create_vcpu(0).expect("KVM_CREATE_VCPU should succeed");
    let error = vcpu
        .inject_interrupt(VECTOR)
        .expect_err("a userspace injection should be refused when the kernel delivers interrupts");
    assert_ioctl_errno(&error, Request::Interrupt, libc::ENXIO);
}

#[test]
fn second_interrupt_controller_is_refused_with_eexist() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.create_irqchip()
        .expect("the first interrupt controller should be created");
    let error = vm
        .create_irqchip()
        .expect_err("a second interrupt controller should be refused");
    assert_ioctl_errno(&error, Request::CreateIrqchip, libc::EEXIST);
}

#[test]
fn interrupt_controller_after_a_vcpu_is_refused_with_einval() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let _vcpu = vm.create_vcpu(0).expect("KVM_CREATE_VCPU should succeed");
    let error = vm
        .create_irqchip()
        .expect_err("the interrupt controller must exist before the first vCPU");
    assert_ioctl_errno(&error, Request::CreateIrqchip, libc::EINVAL);
}

fn assert_ioctl_errno(error: &KvmError, expected: Request, errno: i32) {
    assert!(
        matches!(error, KvmError::Ioctl { request, source }
            if *request == expected && source.raw_os_error() == Some(errno)),
        "{expected:?} should fail with errno {errno}, got {error:?}"
    );
}
