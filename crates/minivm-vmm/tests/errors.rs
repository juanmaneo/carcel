//! Checks that each way a boot can fail returns its typed error.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use std::error::Error;

use common::{LOAD_ADDRESS, echo_eax, elf_image, pvh_image};
use minivm::ElfError;
use minivm_vmm::{BootConfig, VmmError, boot_pvh};
use sandbox_hal::kvm::{Exit, KvmError, Request};

const MIB: usize = 1024 * 1024;

/// Guest code that writes to the console forever, one byte per exit.
const CONSOLE_LOOP: [u8; 7] = [0x66, 0xba, 0xe9, 0x00, 0xee, 0xeb, 0xf9];

fn config_with_memory(memory_bytes: usize) -> BootConfig {
    BootConfig {
        memory_bytes,
        ..BootConfig::default()
    }
}

#[test]
fn image_that_is_not_elf_is_rejected() {
    let error = boot_pvh(b"not elf", &BootConfig::default())
        .expect_err("a non-ELF image should be rejected before any KVM request");
    assert!(
        matches!(&error, VmmError::Elf(ElfError::TruncatedHeader)),
        "a 7-byte image should fail with TruncatedHeader, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "guest image is not a valid ELF executable",
        "the boot error should name the image problem without repeating the parser's reason"
    );
    assert_eq!(
        error.source().map(ToString::to_string).as_deref(),
        Some("ELF image is shorter than its 64-byte header"),
        "the parser's reason should be the source of the boot error"
    );
}

#[test]
fn image_without_a_pvh_note_is_rejected() {
    let image = elf_image(u64::from(LOAD_ADDRESS), &[0xf4], 0, None);
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("an ELF image without a PVH note should not boot");
    assert!(
        matches!(&error, VmmError::NoPvhEntry),
        "an image without the Xen PVH note should fail with NoPvhEntry, got {error:?}"
    );
}

#[test]
fn memory_size_that_is_not_page_aligned_is_rejected_by_kvm() {
    let image = pvh_image(&[0xf4], 0);
    let error = boot_pvh(&image, &config_with_memory(0x1001))
        .expect_err("KVM should refuse a memory size that is not a page multiple");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::SetUserMemoryRegion, source })
                if source.raw_os_error() == Some(libc::EINVAL)
        ),
        "an unaligned memory size should fail SET_USER_MEMORY_REGION with EINVAL, got {error:?}"
    );
}

#[test]
fn memory_size_beyond_the_address_space_is_rejected() {
    let image = pvh_image(&[0xf4], 0);
    let error = boot_pvh(&image, &config_with_memory(1 << 47))
        .expect_err("mapping 128 TiB of guest RAM should fail");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Map { source, .. })
                if source.raw_os_error() == Some(libc::ENOMEM)
        ),
        "mapping more than the address space should fail with ENOMEM, got {error:?}"
    );
}

#[test]
fn load_segment_at_the_start_info_block_is_rejected() {
    let image = elf_image(0x6000, &[0xf4], 0, Some(0x6000));
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a segment on top of the start-info block should be rejected");
    assert!(
        matches!(&error, VmmError::OverlapsStartInfo { address: 0x6000 }),
        "a segment at 0x6000 should fail with OverlapsStartInfo, got {error:?}"
    );
}

#[test]
fn start_info_outside_guest_ram_is_rejected() {
    // The segment at 0x1000 fits in 16 KiB of RAM, but the start-info block at 0x6000 does not.
    let image = elf_image(0x1000, &[0xf4], 0, Some(0x1000));
    let error = boot_pvh(&image, &config_with_memory(0x4000))
        .expect_err("the start-info block should not fit in 16 KiB of RAM");
    assert!(
        matches!(
            &error,
            VmmError::GuestWrite {
                address: 0x6000,
                source: KvmError::GuestRange { .. }
            }
        ),
        "the start-info write should fail with GuestRange at 0x6000, got {error:?}"
    );
}

#[test]
fn load_segment_past_the_end_of_guest_ram_is_rejected() {
    let image = pvh_image(&[0xf4], 0);
    let config = config_with_memory(usize::try_from(LOAD_ADDRESS).expect("load address fits"));
    let error = boot_pvh(&image, &config)
        .expect_err("a segment that starts at the end of guest RAM should not be written");
    assert!(
        matches!(
            &error,
            VmmError::GuestWrite { address, source: KvmError::GuestRange { .. } }
                if *address == u64::from(LOAD_ADDRESS)
        ),
        "the segment write should fail with GuestRange at the load address, got {error:?}"
    );
}

#[test]
fn bss_past_the_end_of_guest_ram_is_rejected() {
    let image = pvh_image(&[0xf4], 0x2000);
    let config = config_with_memory(MIB + 0x1000);
    let error = boot_pvh(&image, &config)
        .expect_err("a bss that extends past guest RAM should not be zeroed");
    assert!(
        matches!(
            &error,
            VmmError::GuestWrite { address, source: KvmError::GuestRange { .. } }
                if *address == u64::from(LOAD_ADDRESS) + 1
        ),
        "the bss zeroing should fail with GuestRange just after the code, got {error:?}"
    );
}

#[test]
fn guest_console_output_exceeding_the_budget_fails_with_the_typed_limit() {
    let image = pvh_image(&echo_eax(&[0xb8, 0x78, 0x56, 0x34, 0x12]), 0);
    let config = BootConfig {
        max_console_bytes: 3,
        ..BootConfig::default()
    };
    let error = boot_pvh(&image, &config)
        .expect_err("console output above the configured budget should stop the guest");
    assert!(
        matches!(&error, VmmError::ConsoleLimit { limit: 3 }),
        "the guest should fail with ConsoleLimit at three bytes, got {error:?}"
    );
}

#[test]
fn guest_that_never_halts_hits_the_exit_limit() {
    let image = pvh_image(&CONSOLE_LOOP, 0);
    let config = BootConfig {
        max_exits: 10,
        ..BootConfig::default()
    };
    let error =
        boot_pvh(&image, &config).expect_err("a guest that loops forever should be stopped");
    assert!(
        matches!(&error, VmmError::ExitLimit { limit: 10 }),
        "a guest that never halts should fail with ExitLimit after 10 exits, got {error:?}"
    );
}

#[test]
fn guest_port_read_is_an_unexpected_exit() {
    // in al, dx with dx = 0
    let image = pvh_image(&[0xec, 0xf4], 0);
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a read from port 0 should not be served by the monitor");
    assert!(
        matches!(
            &error,
            VmmError::UnexpectedExit {
                exit: Exit::IoIn { port: 0, size: 1 }
            }
        ),
        "an in from port 0 should fail with UnexpectedExit IoIn, got {error:?}"
    );
}

#[test]
fn guest_write_to_another_port_is_an_unexpected_exit() {
    // mov dx, 0x80; out dx, al (al = 0); hlt
    let image = pvh_image(&[0x66, 0xba, 0x80, 0x00, 0xee, 0xf4], 0);
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a write to port 0x80 should not be served by the monitor");
    assert!(
        matches!(
            &error,
            VmmError::UnexpectedExit {
                exit: Exit::IoOut { port: 0x80, size: 1, data }
            } if data == &[0]
        ),
        "an out to port 0x80 should fail with UnexpectedExit IoOut carrying one zero byte, got {error:?}"
    );
}

#[test]
fn guest_fault_with_no_idt_shuts_down() {
    // ud2 with an empty IDT: the exception cannot be delivered, so the vCPU triple-faults
    let image = pvh_image(&[0x0f, 0x0b], 0);
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a guest that triple-faults should not report a halt");
    assert!(
        matches!(
            &error,
            VmmError::UnexpectedExit {
                exit: Exit::Shutdown
            }
        ),
        "a triple fault should fail with UnexpectedExit Shutdown, got {error:?}"
    );
}
