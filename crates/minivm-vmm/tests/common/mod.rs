//! Guest images and child-process helpers for the monitor tests. Each image is a PVH ELF
//! executable built around hand-assembled 32-bit machine code, so the tests need no guest
//! toolchain.

#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these helpers"
)]

use std::process::Command;

/// Runs the ignored test `child` in a new process of this test binary and asserts that it passed.
///
/// The child reads `scenario` from the environment variable `variable`, which [`expect_scenario`]
/// checks.
pub fn run_child(variable: &str, child: &str, scenario: &str) {
    let exe = std::env::current_exe().expect("the test binary path should be known");
    let output = Command::new(exe)
        .args([
            "--exact",
            child,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(variable, scenario)
        .output()
        .expect("the test binary should start as a child process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "scenario {scenario} should pass in its child process\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the child process should run exactly its one test\nstdout:\n{stdout}"
    );
}

/// Panics unless this process was started by [`run_child`] for `scenario`.
pub fn expect_scenario(variable: &str, scenario: &str) {
    let marker = std::env::var(variable)
        .expect("this test runs only as a child of its parent test, which sets the marker");
    assert_eq!(
        marker, scenario,
        "the child should run the scenario its parent asked for"
    );
}

/// Load address and PVH entry of the standard guest. Fits in the 32-bit note field.
pub const LOAD_ADDRESS: u32 = 0x10_0000;

/// Guest RAM size used by the standard guest.
pub const MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// vCPU exits made by a guest from [`echo_eax`]: four console writes and one `hlt`.
pub const ECHO_EXITS: u64 = 5;

/// Guest-physical address of the PVH start-info block, which the guest receives in `ebx`.
pub const START_INFO_ADDRESS: u32 = 0x6000;

/// Magic number at the start of the PVH start-info block.
pub const START_INFO_MAGIC: u32 = 0x336e_c578;

/// Returns a PVH image whose code is loaded at [`LOAD_ADDRESS`], followed by `bss` zeroed bytes.
pub fn pvh_image(code: &[u8], bss: u64) -> Vec<u8> {
    elf_image(u64::from(LOAD_ADDRESS), code, bss, Some(LOAD_ADDRESS))
}

/// ELF segment permission bits.
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

/// One `PT_LOAD` segment for [`elf_with_segments`]: `data` at `address` (both virtual and
/// physical), followed by `bss` zeroed bytes, with the `PF_*` permission bits in `flags`.
pub struct SegmentSpec<'a> {
    pub address: u64,
    pub flags: u32,
    pub data: &'a [u8],
    pub bss: u64,
}

/// Returns a 64-bit little-endian ELF executable with one read-execute load segment at `load`
/// that holds `code` followed by `bss` zeroed bytes. The ELF entry point is `load`, and the Xen
/// PVH note declares `pvh_entry` when it is `Some`. Without a note, the image has no PVH entry.
pub fn elf_image(load: u64, code: &[u8], bss: u64, pvh_entry: Option<u32>) -> Vec<u8> {
    let segment = SegmentSpec {
        address: load,
        flags: PF_R | PF_X,
        data: code,
        bss,
    };
    elf_with_segments(load, &[segment], pvh_entry)
}

/// Returns a 64-bit little-endian ELF executable with the ELF entry point `entry` and one load
/// segment per element of `segments`, in order. The Xen PVH note declares `pvh_entry` when it is
/// `Some`.
///
/// Segment `i` is stored at file offset `0x1000 * (i + 1)` plus its address's offset within a
/// page, so every segment satisfies the 4 KiB alignment rule; each segment's data must fit in
/// one page.
pub fn elf_with_segments(
    entry: u64,
    segments: &[SegmentSpec<'_>],
    pvh_entry: Option<u32>,
) -> Vec<u8> {
    const PAGE: u64 = 0x1000;
    const PT_LOAD: u32 = 1;
    const PT_NOTE: u32 = 4;

    let load_count = u16::try_from(segments.len()).expect("test segment count should fit");
    let phnum = load_count + u16::from(pvh_entry.is_some());
    let note_offset = 64 + 56 * u64::from(phnum);
    let mut image = Vec::new();
    image.extend_from_slice(b"\x7fELF");
    image.extend_from_slice(&[2, 1, 1]); // ELFCLASS64, ELFDATA2LSB, EV_CURRENT
    image.extend_from_slice(&[0; 9]); // OS/ABI, ABI version, padding
    image.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    image.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    image.extend_from_slice(&1u32.to_le_bytes()); // e_version
    image.extend_from_slice(&entry.to_le_bytes()); // e_entry
    image.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    image.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    image.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    image.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    image.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    image.extend_from_slice(&phnum.to_le_bytes());
    image.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    image.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    image.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx

    let offsets: Vec<u64> = (1..)
        .zip(segments)
        .map(|(page, segment)| page * PAGE + segment.address % PAGE)
        .collect();
    for (segment, offset) in segments.iter().zip(&offsets) {
        let data_len = u64::try_from(segment.data.len()).expect("test data should fit in a u64");
        assert!(
            segment.address % PAGE + data_len <= PAGE,
            "each test segment's data should fit in its page"
        );
        push_program_header(
            &mut image,
            PT_LOAD,
            segment.flags,
            *offset,
            segment.address,
            data_len,
            data_len + segment.bss,
        );
    }
    if let Some(pvh) = pvh_entry {
        push_program_header(&mut image, PT_NOTE, PF_R, note_offset, 0, 20, 20);
        image.extend_from_slice(&4u32.to_le_bytes()); // namesz
        image.extend_from_slice(&4u32.to_le_bytes()); // descsz
        image.extend_from_slice(&18u32.to_le_bytes()); // XEN_ELFNOTE_PHYS32_ENTRY
        image.extend_from_slice(b"Xen\0");
        image.extend_from_slice(&pvh.to_le_bytes());
    }
    for (segment, offset) in segments.iter().zip(&offsets) {
        let start = usize::try_from(*offset).expect("test file offsets should fit in usize");
        image.resize(start, 0);
        image.extend_from_slice(segment.data);
    }
    image
}

fn push_program_header(
    image: &mut Vec<u8>,
    segment_type: u32,
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    memory_size: u64,
) {
    image.extend_from_slice(&segment_type.to_le_bytes());
    image.extend_from_slice(&flags.to_le_bytes());
    image.extend_from_slice(&offset.to_le_bytes());
    image.extend_from_slice(&address.to_le_bytes()); // p_vaddr
    image.extend_from_slice(&address.to_le_bytes()); // p_paddr
    image.extend_from_slice(&file_size.to_le_bytes());
    image.extend_from_slice(&memory_size.to_le_bytes());
    image.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
}

/// Returns code that runs `load_eax`, which must leave a value in `eax`, then writes the four
/// bytes of `eax` to port `0xE9` (low byte first) and executes `hlt`.
pub fn echo_eax(load_eax: &[u8]) -> Vec<u8> {
    let mut code = load_eax.to_vec();
    code.extend_from_slice(&[0x66, 0xba, 0xe9, 0x00]); // mov dx, 0xe9
    for _ in 0..4 {
        code.extend_from_slice(&[0xee, 0xc1, 0xe8, 0x08]); // out dx, al; shr eax, 8
    }
    code.push(0xf4); // hlt
    code
}
