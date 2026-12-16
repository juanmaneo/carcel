//! Request numbers and structure layouts from `<linux/kvm.h>` for x86_64 hosts.
//!
//! The kernel ABI is fixed, so every structure size is asserted at compile time.

use std::ffi::c_int;

pub(super) const KVMIO: u8 = 0xAE;
pub(super) const API_VERSION: c_int = 12;

// Request numbers within the `KVMIO` group. The direction (none, read, or write) is chosen by
// the call type in `sys.rs`, which derives the ioctl number from the size of the structure.
pub(super) const GET_API_VERSION: u8 = 0x00;
pub(super) const CREATE_VM: u8 = 0x01;
pub(super) const GET_VCPU_MMAP_SIZE: u8 = 0x04;
pub(super) const CREATE_VCPU: u8 = 0x41;
pub(super) const SET_USER_MEMORY_REGION: u8 = 0x46;
pub(super) const CREATE_IRQCHIP: u8 = 0x60;
pub(super) const RUN: u8 = 0x80;
pub(super) const GET_REGS: u8 = 0x81;
pub(super) const SET_REGS: u8 = 0x82;
pub(super) const GET_SREGS: u8 = 0x83;
pub(super) const SET_SREGS: u8 = 0x84;
pub(super) const INTERRUPT: u8 = 0x86;

pub(super) const EXIT_IO: u32 = 2;
pub(super) const EXIT_HLT: u32 = 5;
pub(super) const EXIT_MMIO: u32 = 6;
pub(super) const EXIT_SHUTDOWN: u32 = 8;
pub(super) const EXIT_FAIL_ENTRY: u32 = 9;
pub(super) const EXIT_INTERNAL_ERROR: u32 = 17;
pub(super) const IO_DIRECTION_IN: u8 = 0;

/// Bytes of `struct kvm_run` that the decoder reads: the fields up to `exit_reason` and the
/// `io` / `mmio` / `fail_entry` / `internal` members of the exit union, which all start at offset
/// 32. `mmio` is the longest of them, ending with `is_write` at offset 52 and padded to 56.
pub(super) const RUN_HEADER_LEN: usize = 56;
pub(super) const RUN_IMMEDIATE_EXIT: usize = 1;
pub(super) const RUN_EXIT_REASON: usize = 8;
pub(super) const RUN_READY_FOR_INTERRUPT_INJECTION: usize = 12;
pub(super) const UNION_WORD: usize = 32;
pub(super) const IO_DIRECTION: usize = 32;
pub(super) const IO_SIZE: usize = 33;
pub(super) const IO_PORT: usize = 34;
pub(super) const IO_COUNT: usize = 36;
pub(super) const IO_DATA_OFFSET: usize = 40;
pub(super) const MMIO_PHYS_ADDR: usize = 32;
pub(super) const MMIO_DATA: usize = 40;
pub(super) const MMIO_DATA_CAPACITY: usize = 8;
pub(super) const MMIO_LEN: usize = 48;
pub(super) const MMIO_IS_WRITE: usize = 52;

// Each reader takes a header that the caller has checked to be `RUN_HEADER_LEN` bytes, and an
// offset whose field ends inside it; that is why the indexing below cannot go out of bounds.

pub(super) fn read_u8(header: &[u8], offset: usize) -> u8 {
    header[offset]
}

pub(super) fn read_u16(header: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([header[offset], header[offset + 1]])
}

pub(super) fn read_u32(header: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        header[offset],
        header[offset + 1],
        header[offset + 2],
        header[offset + 3],
    ])
}

pub(super) fn read_u64(header: &[u8], offset: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&header[offset..offset + 8]);
    u64::from_ne_bytes(bytes)
}

/// `struct kvm_regs`: general-purpose registers and flags.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

/// `struct kvm_segment`: one segment register cache entry. Field names follow the kernel.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    /// The `type` field of the kernel structure: the descriptor type, in the low four bits.
    pub segment_type: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

/// `struct kvm_dtable`: a descriptor table register (GDTR or IDTR).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

/// `struct kvm_sregs`: segment, descriptor-table, and control registers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sregs {
    pub cs: Segment,
    pub ds: Segment,
    pub es: Segment,
    pub fs: Segment,
    pub gs: Segment,
    pub ss: Segment,
    pub tr: Segment,
    pub ldt: Segment,
    pub gdt: Dtable,
    pub idt: Dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

/// `struct kvm_userspace_memory_region`: one guest memory slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct UserMemoryRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

/// `struct kvm_interrupt`: the vector that `KVM_INTERRUPT` queues for injection.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Interrupt {
    pub irq: u32,
}

const _: () = assert!(size_of::<Regs>() == 144, "kvm_regs layout");
const _: () = assert!(size_of::<Segment>() == 24, "kvm_segment layout");
const _: () = assert!(size_of::<Dtable>() == 16, "kvm_dtable layout");
const _: () = assert!(size_of::<Sregs>() == 312, "kvm_sregs layout");
const _: () = assert!(
    size_of::<UserMemoryRegion>() == 32,
    "kvm_userspace_memory_region layout"
);
const _: () = assert!(size_of::<Interrupt>() == 4, "kvm_interrupt layout");
