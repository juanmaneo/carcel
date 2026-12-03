//! PVH boot state: the start-info block and the 32-bit protected-mode entry registers.
//!
//! The layouts follow the Xen PVH boot ABI: `hvm_start_info` version 1, followed by one
//! `hvm_memmap_table_entry`. The guest reads them through the address the monitor passes in `ebx`.

use sandbox_hal::kvm::{Regs, Segment, Sregs};

const START_INFO_MAGIC: u32 = 0x336e_c578;
const START_INFO_VERSION: u32 = 1;
const START_INFO_LEN: u64 = 56;
const MEMMAP_ENTRY_LEN: u64 = 24;
const MEMMAP_TYPE_RAM: u32 = 1;

/// Guest-physical address of the start-info block.
///
/// The block sits in low RAM below the usual kernel load address. The loader rejects any
/// segment that overlaps it, so the guest image cannot overwrite the block it is booted with.
pub(crate) const START_INFO_GPA: u64 = 0x6000;

const START_INFO_BLOCK_LEN: u64 = START_INFO_LEN + MEMMAP_ENTRY_LEN;

/// Returns whether the guest-physical range `[address, address + len)` overlaps the block.
pub(crate) const fn overlaps_start_info(address: u64, len: u64) -> bool {
    address < START_INFO_GPA + START_INFO_BLOCK_LEN && START_INFO_GPA < address + len
}

/// Builds the start-info block followed by a one-entry memory map.
///
/// The memory map reports `memory_bytes` of RAM starting at guest-physical address zero.
pub(crate) fn start_info(memory_bytes: u64) -> Vec<u8> {
    let memmap_paddr = START_INFO_GPA + START_INFO_LEN;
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
    block
}

/// Returns the entry registers: `rip` at the PVH entry, `rbx` at the start-info block, and
/// EFLAGS with only its reserved bit 1 set, so interrupts stay disabled.
pub(crate) fn entry_regs(entry: u32) -> Regs {
    Regs {
        rip: u64::from(entry),
        rbx: START_INFO_GPA,
        rflags: 0x2,
        ..Regs::default()
    }
}

/// Returns flat 32-bit protected-mode state with paging off, as the PVH boot ABI requires.
///
/// The IDT is empty, so an exception escalates to a triple fault that exits to the monitor.
pub(crate) fn entry_sregs() -> Sregs {
    let flat_data = Segment {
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
        // PE set and PG clear; ET (bit 4) is hardwired to 1 on modern CPUs.
        cr0: 0x11,
        ..Sregs::default()
    }
}
