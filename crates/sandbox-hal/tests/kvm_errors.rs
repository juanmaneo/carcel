//! Checks that the kernel's rejections surface as typed errors that carry the request and errno.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use sandbox_hal::kvm::{ImmediateExit, Kvm, KvmError, Request};

/// Returns the errno inside a [`KvmError::Ioctl`] for `expected`, and panics otherwise.
fn assert_ioctl_errno(error: &KvmError, expected: Request, errno: i32) {
    match error {
        KvmError::Ioctl { request, source } => {
            assert_eq!(
                *request, expected,
                "the error should name the failed request"
            );
            assert_eq!(
                source.raw_os_error(),
                Some(errno),
                "{expected:?} should fail with errno {errno}, got {source}"
            );
        }
        other => panic!("{expected:?} should fail with an Ioctl error, got {other:?}"),
    }
}

#[test]
fn duplicate_vcpu_id_is_rejected_with_eexist() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let _first = vm
        .create_vcpu(0)
        .expect("the first vCPU 0 should be created");
    let error = vm
        .create_vcpu(0)
        .expect_err("a second vCPU with id 0 should be rejected");
    assert_ioctl_errno(&error, Request::CreateVcpu, libc::EEXIST);
}

#[test]
fn vcpu_id_beyond_the_vm_limit_is_rejected_with_einval() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let error = vm
        .create_vcpu(u32::MAX)
        .expect_err("a vCPU id far beyond the VM limit should be rejected");
    assert_ioctl_errno(&error, Request::CreateVcpu, libc::EINVAL);
}

#[test]
fn overlapping_memory_slot_is_rejected_with_eexist() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0, common::RAM_SIZE)
        .expect("the first RAM slot should be accepted");
    let error = vm
        .add_memory(1, 0x1000, 0x1000)
        .expect_err("a slot inside the first slot should be rejected");
    assert_ioctl_errno(&error, Request::SetUserMemoryRegion, libc::EEXIST);
}

#[test]
fn memory_slot_id_beyond_the_limit_is_rejected_with_einval() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let error = vm
        .add_memory(0xffff, 0, 0x1000)
        .expect_err("slot 0xffff should be rejected as out of range");
    assert_ioctl_errno(&error, Request::SetUserMemoryRegion, libc::EINVAL);
}

#[test]
fn unaligned_memory_slot_is_rejected_with_einval() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let error = vm
        .add_memory(0, 0x800, 0x1000)
        .expect_err("a guest address that is not page-aligned should be rejected");
    assert_ioctl_errno(&error, Request::SetUserMemoryRegion, libc::EINVAL);
}

#[test]
fn memory_slot_that_wraps_the_guest_address_space_is_rejected_with_einval() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let error = vm
        .add_memory(0, u64::MAX - 0xfff, 0x2000)
        .expect_err("a slot whose end wraps past 2^64 should be rejected");
    assert_ioctl_errno(&error, Request::SetUserMemoryRegion, libc::EINVAL);
}

#[test]
fn memory_slot_larger_than_host_memory_is_refused_by_mmap() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let size = 1usize << 47;
    let error = vm
        .add_memory(0, 0, size)
        .expect_err("a 128 TiB slot should exceed what the host will map");
    assert!(
        matches!(&error, KvmError::Map { len, source } if *len == size && source.raw_os_error() == Some(libc::ENOMEM)),
        "mapping 128 TiB should fail with ENOMEM, got {error:?}"
    );
}

#[test]
fn zero_length_memory_slot_is_refused_by_mmap() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    let error = vm
        .add_memory(0, 0, 0)
        .expect_err("a zero-length slot should be rejected");
    assert!(
        matches!(&error, KvmError::Map { len: 0, source } if source.raw_os_error() == Some(libc::EINVAL)),
        "mapping zero bytes should fail with EINVAL, got {error:?}"
    );
}

#[test]
fn guest_write_below_the_slot_is_rejected() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0x10_0000, 0x1_0000)
        .expect("a RAM slot at 1 MiB should be accepted");
    let error = vm
        .write_memory(0, &[1])
        .expect_err("a write below the slot should be rejected");
    assert!(
        matches!(error, KvmError::GuestRange { start: 0, len: 1 }),
        "a write below the slot should report its range, got {error:?}"
    );
}

#[test]
fn guest_range_straddling_the_slot_end_is_rejected() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0x10_0000, 0x1_0000)
        .expect("a RAM slot at 1 MiB should be accepted");
    let error = vm
        .write_memory(0x10_ffff, &[1, 2])
        .expect_err("a write that crosses the slot end should be rejected");
    assert!(
        matches!(
            error,
            KvmError::GuestRange {
                start: 0x10_ffff,
                len: 2
            }
        ),
        "a write crossing the slot end should report its range, got {error:?}"
    );
}

#[test]
fn guest_write_far_past_the_slot_end_is_rejected() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0x10_0000, 0x1_0000)
        .expect("a RAM slot at 1 MiB should be accepted");
    let error = vm
        .write_memory(0x12_0000, &[1])
        .expect_err("a write two slot lengths past the slot start should be rejected");
    assert!(
        matches!(
            error,
            KvmError::GuestRange {
                start: 0x12_0000,
                len: 1
            }
        ),
        "a write past the slot end should report its range, got {error:?}"
    );
}

#[test]
fn guest_zero_range_past_the_slot_end_is_rejected() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0x10_0000, 0x1_0000)
        .expect("a RAM slot at 1 MiB should be accepted");
    let error = vm
        .zero_memory(0x11_0000, 0x10)
        .expect_err("zeroing past the slot end should be rejected");
    assert!(
        matches!(
            error,
            KvmError::GuestRange {
                start: 0x11_0000,
                len: 0x10
            }
        ),
        "zeroing past the slot end should report its range, got {error:?}"
    );
}

#[test]
fn guest_memory_is_readable_back_after_a_zero_fill() {
    let kvm = Kvm::open().expect("opening /dev/kvm should succeed on this host");
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM should succeed");
    vm.add_memory(0, 0x10_0000, 0x1_0000)
        .expect("a RAM slot at 1 MiB should be accepted");
    // The guest reads the byte just before the zeroed range and the first zeroed byte, then halts.
    let code = [
        0xa0, 0x43, 0x00, 0x10, 0x00, // mov al, [0x100043]
        0x66, 0xba, 0xe9, 0x00, // mov dx, 0xe9
        0xee, // out dx, al
        0xa0, 0x44, 0x00, 0x10, 0x00, // mov al, [0x100044]
        0xee, // out dx, al
        0xf4, // hlt
    ];
    vm.write_memory(0x10_0000, &code)
        .expect("the guest code should fit in the slot");
    vm.write_memory(0x10_0040, &[0xaa; 16])
        .expect("writing inside the slot should succeed");
    vm.zero_memory(0x10_0044, 4)
        .expect("zeroing inside the slot should succeed");
    let mut vcpu = vm.create_vcpu(0).expect("KVM_CREATE_VCPU should succeed");
    vcpu.set_sregs(&common::protected_mode_sregs())
        .expect("protected-mode state should be accepted");
    vcpu.set_regs(&common::entry_regs(0x10_0000))
        .expect("KVM_SET_REGS should succeed");
    assert_eq!(
        vcpu.run()
            .expect("the guest should report the byte before the zeroed range"),
        sandbox_hal::kvm::Exit::IoOut {
            port: 0xe9,
            size: 1,
            data: vec![0xaa],
        },
        "the byte just before the zeroed range should keep its value"
    );
    assert_eq!(
        vcpu.run()
            .expect("the guest should report the first zeroed byte"),
        sandbox_hal::kvm::Exit::IoOut {
            port: 0xe9,
            size: 1,
            data: vec![0],
        },
        "the first byte of the zeroed range should read as zero"
    );
    assert_eq!(
        vcpu.run().expect("the guest should halt after its reads"),
        sandbox_hal::kvm::Exit::Hlt,
        "the guest should halt after reporting both bytes"
    );
}

#[test]
fn invalid_special_registers_are_rejected_with_einval() {
    let (_vm, mut vcpu) = common::boot_protected(&[0xf4]);
    let mut sregs = common::protected_mode_sregs();
    // Bit 63 of CR4 is reserved on every x86_64 CPU.
    sregs.cr4 = 1 << 63;
    let error = vcpu
        .set_sregs(&sregs)
        .expect_err("a reserved CR4 bit should be rejected");
    assert_ioctl_errno(&error, Request::SetSregs, libc::EINVAL);
}

#[test]
fn immediate_exit_makes_run_fail_with_eintr_until_cleared() {
    let (_vm, mut vcpu) = common::boot_protected(&[0xf4]);
    vcpu.set_immediate_exit(ImmediateExit::Enabled)
        .expect("the run area header should be writable");
    let error = vcpu
        .run()
        .expect_err("KVM_RUN with immediate_exit set should return EINTR");
    assert_ioctl_errno(&error, Request::Run, libc::EINTR);
    vcpu.set_immediate_exit(ImmediateExit::Disabled)
        .expect("the run area header should be writable");
    assert_eq!(
        vcpu.run()
            .expect("the guest should run once the flag is cleared"),
        sandbox_hal::kvm::Exit::Hlt,
        "after clearing immediate_exit the guest should halt"
    );
}
