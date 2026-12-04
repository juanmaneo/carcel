//! Boots hand-assembled PVH guests on KVM and checks what they write to the debug console.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use common::{
    ECHO_EXITS, LOAD_ADDRESS, MEMORY_BYTES, START_INFO_ADDRESS, START_INFO_MAGIC, echo_eax,
    elf_image, pvh_image,
};
use minivm_vmm::{BootConfig, boot_pvh};

const MIB: usize = 1024 * 1024;

#[test]
fn guest_receives_start_info_address_in_ebx() {
    // mov eax, ebx
    let image = pvh_image(&echo_eax(&[0x89, 0xd8]), 0);
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that echoes ebx should boot and halt");
    assert_eq!(
        halted.console(),
        START_INFO_ADDRESS.to_le_bytes(),
        "ebx should hold the guest-physical address of the start-info block"
    );
}

#[test]
fn start_info_begins_with_the_pvh_magic() {
    // mov eax, [ebx]
    let image = pvh_image(&echo_eax(&[0x8b, 0x03]), 0);
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that reads the start-info magic should boot and halt");
    assert_eq!(
        halted.console(),
        START_INFO_MAGIC.to_le_bytes(),
        "the start-info block should begin with the PVH magic number"
    );
}

#[test]
fn start_info_points_at_the_memory_map_after_its_header() {
    // mov eax, [ebx + 0x28]: memmap_paddr, which follows the 56-byte header
    let image = pvh_image(&echo_eax(&[0x8b, 0x43, 0x28]), 0);
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that reads memmap_paddr should boot and halt");
    let memmap = START_INFO_ADDRESS + 56;
    assert_eq!(
        halted.console(),
        memmap.to_le_bytes(),
        "memmap_paddr should point just past the 56-byte start-info header"
    );
}

#[test]
fn memory_map_reports_the_default_ram_size() {
    // mov eax, [0x6040]: the low dword of the RAM entry's size field
    let image = pvh_image(&echo_eax(&[0xa1, 0x40, 0x60, 0x00, 0x00]), 0);
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that reads the memory map should boot and halt");
    let size = u32::try_from(MEMORY_BYTES).expect("the default RAM size should fit in 32 bits");
    assert_eq!(
        halted.console(),
        size.to_le_bytes(),
        "the memory map should report the default 16 MiB of RAM"
    );
}

#[test]
fn memory_map_reports_the_configured_ram_size() {
    // mov eax, [0x6040]: the low dword of the RAM entry's size field
    let image = pvh_image(&echo_eax(&[0xa1, 0x40, 0x60, 0x00, 0x00]), 0);
    let config = BootConfig {
        memory_bytes: 32 * MIB,
        ..BootConfig::default()
    };
    let halted = boot_pvh(&image, &config)
        .expect("the guest that reads the memory map should boot with 32 MiB of RAM");
    let size = u32::try_from(32 * MIB).expect("32 MiB should fit in 32 bits");
    assert_eq!(
        halted.console(),
        size.to_le_bytes(),
        "the memory map should report the configured 32 MiB of RAM"
    );
}

#[test]
fn load_segment_bytes_are_copied_to_the_load_address() {
    // mov eax, [LOAD]: the first four bytes of this image's own code
    let image = pvh_image(&echo_eax(&[0xa1, 0x00, 0x00, 0x10, 0x00]), 0);
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that reads its own code should boot and halt");
    assert_eq!(
        halted.console(),
        [0xa1, 0x00, 0x00, 0x10],
        "the segment's file bytes should be at the load address"
    );
}

#[test]
fn bss_bytes_read_as_zero() {
    // mov eax, [LOAD + 0x100]: inside the bss, which starts after the 26-byte code
    let image = pvh_image(&echo_eax(&[0xa1, 0x00, 0x01, 0x10, 0x00]), 0x200);
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that reads its bss should boot and halt");
    assert_eq!(
        halted.console(),
        [0, 0, 0, 0],
        "the bss should read as zero bytes"
    );
}

#[test]
fn entry_point_comes_from_the_pvh_note_not_the_elf_header() {
    // The ELF header's entry is the `hlt` at the load address; the note points past it, at the
    // echo code. A monitor that used the header entry would halt with no console output.
    let mut code = vec![0xf4];
    code.extend(echo_eax(&[0x89, 0xd8]));
    let image = elf_image(u64::from(LOAD_ADDRESS), &code, 0, Some(LOAD_ADDRESS + 1));
    let halted = boot_pvh(&image, &BootConfig::default())
        .expect("the guest should boot at the PVH entry and halt");
    assert_eq!(
        halted.console(),
        START_INFO_ADDRESS.to_le_bytes(),
        "the vCPU should start at the PVH entry from the Xen note"
    );
    assert_eq!(
        halted.exits(),
        ECHO_EXITS,
        "the echo code should make exactly its four console writes and one hlt"
    );
}

#[test]
fn default_config_has_16_mib_1000_exits_and_a_64_kib_console_budget() {
    assert_eq!(
        BootConfig::default(),
        BootConfig {
            memory_bytes: MEMORY_BYTES,
            max_exits: 1000,
            max_console_bytes: 64 * 1024,
        },
        "the default boot config should bound RAM, exits, and collected console output"
    );
}
