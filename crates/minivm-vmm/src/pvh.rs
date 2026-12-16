//! PVH boot state: the monitor's boot-data block and the 32-bit protected-mode entry registers.
//!
//! The block starts with the Xen PVH boot ABI's `hvm_start_info` version 1 and one
//! `hvm_memmap_table_entry`, which the guest reads through the address the monitor passes in
//! `ebx`. A flat GDT, the exception IDT, and its stubs follow, and the block ends with the boot
//! stack that `esp` points at on entry.

use sandbox_hal::kvm::{Dtable, Regs, Segment, Sregs};

use crate::exceptions;

const START_INFO_MAGIC: u32 = 0x336e_c578;
const START_INFO_VERSION: u32 = 1;
const START_INFO_LEN: u32 = 56;
const MEMMAP_ENTRY_LEN: u32 = 24;
const MEMMAP_TYPE_RAM: u32 = 1;

/// Guest-physical address of the boot-data block, which starts with the start-info block.
///
/// The block sits in low RAM below the usual kernel load address. The monitor rejects any load
/// segment that overlaps it, so the guest image cannot overwrite the data it is booted with.
pub(crate) const BOOT_DATA_GPA: u32 = 0x6000;

/// Bytes of the boot-data block, including the boot stack at its end.
pub(crate) const BOOT_DATA_LEN: u32 = 0x1000;

const CODE_SELECTOR: u16 = 0x08;
const DATA_SELECTOR: u16 = 0x10;

/// Null, flat 32-bit ring-0 code, and flat 32-bit ring-0 data descriptors, matching the selectors
/// and cached segment state that [`entry_sregs`] loads.
const GDT: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, //
    0xff, 0xff, 0, 0, 0, 0x9b, 0xcf, 0, //
    0xff, 0xff, 0, 0, 0, 0x93, 0xcf, 0, //
];

const GDT_LEN: u32 = 24;
const GDT_LIMIT: u16 = 23;
const _: () = assert!(GDT.len() == GDT_LEN as usize && GDT_LIMIT as u32 == GDT_LEN - 1);
const GDT_GPA: u32 = BOOT_DATA_GPA + START_INFO_LEN + MEMMAP_ENTRY_LEN;
const IDT_GPA: u32 = GDT_GPA + GDT_LEN;
// `as` widens `u16` to `u32` losslessly; `From` is not usable in a constant.
const STUBS_GPA: u32 = IDT_GPA + exceptions::IDT_LEN as u32;
const STACK_TOP: u32 = BOOT_DATA_GPA + BOOT_DATA_LEN;

/// Bytes between the stubs and the top of the block, which the boot stack uses.
// `as` widens `u16` to `u32` losslessly; `From` is not usable in a constant.
const STACK_LEN: u32 = STACK_TOP - (STUBS_GPA + exceptions::STUBS_LEN as u32);

const _: () = assert!(
    GDT_GPA.is_multiple_of(8) && IDT_GPA.is_multiple_of(8),
    "descriptor tables are 8-aligned"
);
const _: () = assert!(STACK_LEN >= 2048, "the boot stack keeps at least 2 KiB");

/// Returns whether the guest-physical range `[address, address + len)` overlaps the block.
pub(crate) fn overlaps_boot_data(address: u64, len: u64) -> bool {
    address < u64::from(STACK_TOP) && u64::from(BOOT_DATA_GPA) < address + len
}

/// Builds the start-info block with a one-entry memory map, then the GDT, the IDT, and the
/// exception stubs. The boot stack after them is not included; fresh guest RAM is zero.
///
/// The memory map reports `memory_bytes` of RAM starting at guest-physical address zero.
pub(crate) fn boot_data(memory_bytes: u64) -> Vec<u8> {
    let memmap_paddr = u64::from(BOOT_DATA_GPA + START_INFO_LEN);
    let mut block = Vec::new();
    block.extend_from_slice(&START_INFO_MAGIC.to_le_bytes());
    block.extend_from_slice(&START_INFO_VERSION.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes()); // flags
    block.extend_from_slice(&0u32.to_le_bytes()); // nr_modules
    block.extend_from_slice(&0u64.to_le_bytes()); // modlist_paddr
    block.extend_from_slice(&0u64.to_le_bytes()); // cmdline_paddr
    block.extend_from_slice(&0u64.to_le_bytes()); // rsdp_paddr
    block.extend_from_slice(&memmap_paddr.to_le_bytes());
    block.extend_from_slice(&1u32.to_le_bytes()); // memmap_entries
    block.extend_from_slice(&0u32.to_le_bytes()); // reserved
    block.extend_from_slice(&0u64.to_le_bytes()); // memmap addr: RAM starts at zero
    block.extend_from_slice(&memory_bytes.to_le_bytes());
    block.extend_from_slice(&MEMMAP_TYPE_RAM.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes()); // reserved
    block.extend_from_slice(&GDT);
    block.extend(exceptions::idt(STUBS_GPA, CODE_SELECTOR));
    block.extend(exceptions::stubs());
    block
}

/// Returns the entry registers: `rip` at the PVH entry, `rbx` at the start-info block, `rsp` at
/// the top of the boot stack, and EFLAGS with only its reserved bit 1 set, so interrupts stay
/// disabled.
///
/// RAM sizes are page multiples, so RAM that holds the written part of the block also holds the
/// boot stack, which ends on the next page boundary.
pub(crate) fn entry_regs(entry: u32) -> Regs {
    Regs {
        rip: u64::from(entry),
        rbx: u64::from(BOOT_DATA_GPA),
        rsp: u64::from(STACK_TOP),
        rflags: 0x2,
        ..Regs::default()
    }
}

/// Returns flat 32-bit protected-mode state with paging off, as the PVH boot ABI requires, with
/// GDTR and IDTR pointing at the monitor's tables.
///
/// The IDT routes every CPU exception to a stub that reports it to the monitor. A guest that
/// loads its own IDT replaces this one.
pub(crate) fn entry_sregs() -> Sregs {
    let flat_data = Segment {
        limit: 0xffff_ffff,
        selector: DATA_SELECTOR,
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
            selector: CODE_SELECTOR,
            segment_type: 0xb,
            present: 1,
            db: 1,
            s: 1,
            g: 1,
            ..Segment::default()
        },
        ds: flat_data,
        es: flat_data,
        fs: flat_data,
        gs: flat_data,
        ss: flat_data,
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
        gdt: Dtable {
            base: u64::from(GDT_GPA),
            limit: GDT_LIMIT,
            ..Dtable::default()
        },
        idt: Dtable {
            base: u64::from(IDT_GPA),
            limit: exceptions::IDT_LEN - 1,
            ..Dtable::default()
        },
        // PE set and PG clear; ET (bit 4) is hardwired to 1 on modern CPUs.
        cr0: 0x11,
        ..Sregs::default()
    }
}
