//! Checks that each way a boot can fail returns its typed error.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use std::error::Error;

use common::{
    LOAD_ADDRESS, PF_R, PF_W, PF_X, SegmentSpec, echo_eax, elf_image, elf_with_segments, pvh_image,
};
use minivm::{ElfError, ElfLoadError};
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
fn writable_and_executable_segment_is_rejected_by_the_elf_validator() {
    let segment = SegmentSpec {
        address: u64::from(LOAD_ADDRESS),
        flags: PF_R | PF_W | PF_X,
        data: &[0xf4],
        bss: 0,
    };
    let image = elf_with_segments(u64::from(LOAD_ADDRESS), &[segment], Some(LOAD_ADDRESS));
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a writable and executable segment should be rejected before KVM is used");
    assert!(
        matches!(&error, VmmError::Elf(ElfError::WritableExecutableSegment)),
        "a W+X segment should fail ELF validation, got {error:?}"
    );
}

#[test]
fn pvh_entry_outside_every_segment_is_rejected() {
    // The code occupies one byte at the load address, so LOAD + 0x10 is outside the segment.
    let image = elf_image(
        u64::from(LOAD_ADDRESS),
        &[0xf4],
        0,
        Some(LOAD_ADDRESS + 0x10),
    );
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a PVH entry outside the image should be rejected");
    assert!(
        matches!(&error, VmmError::PvhEntryNotExecutable { entry } if *entry == LOAD_ADDRESS + 0x10),
        "an entry past the code should fail with PvhEntryNotExecutable, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "PVH entry 0x100010 is not inside an executable load segment",
        "the error should name the rejected entry address"
    );
}

#[test]
fn pvh_entry_below_every_segment_is_rejected() {
    let image = elf_image(u64::from(LOAD_ADDRESS), &[0xf4], 0, Some(LOAD_ADDRESS - 1));
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a PVH entry below the image should be rejected");
    assert!(
        matches!(&error, VmmError::PvhEntryNotExecutable { entry } if *entry == LOAD_ADDRESS - 1),
        "an entry below the code should fail with PvhEntryNotExecutable, got {error:?}"
    );
}

#[test]
fn pvh_entry_in_a_data_segment_is_rejected() {
    const DATA: u32 = 0x20_0000;
    let code = SegmentSpec {
        address: u64::from(LOAD_ADDRESS),
        flags: PF_R | PF_X,
        data: &[0xf4],
        bss: 0,
    };
    let data = SegmentSpec {
        address: u64::from(DATA),
        flags: PF_R | PF_W,
        data: &[0xf4],
        bss: 0,
    };
    let image = elf_with_segments(u64::from(LOAD_ADDRESS), &[code, data], Some(DATA));
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a PVH entry in a non-executable segment should be rejected");
    assert!(
        matches!(&error, VmmError::PvhEntryNotExecutable { entry: DATA }),
        "an entry in a read-write segment should fail with PvhEntryNotExecutable, got {error:?}"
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
        matches!(&error, VmmError::OverlapsBootData { address: 0x6000 }),
        "a segment at 0x6000 should fail with OverlapsBootData, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "load segment at 0x6000 overlaps the monitor's boot data at 0x6000..0x7000",
        "the error should name the segment and the reserved range"
    );
}

#[test]
fn load_segment_over_the_boot_stack_is_rejected() {
    // The last byte of the boot-data block is the top of the boot stack.
    let image = elf_image(0x6fff, &[0xf4], 0, Some(0x6fff));
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a segment on top of the boot stack should be rejected");
    assert!(
        matches!(&error, VmmError::OverlapsBootData { address: 0x6fff }),
        "a segment at 0x6fff should fail with OverlapsBootData, got {error:?}"
    );
}

#[test]
fn load_segment_ending_just_below_the_boot_data_is_accepted() {
    // The one-byte hlt segment at 0x5fff ends where the boot data begins.
    let image = elf_image(0x5fff, &[0xf4], 0, Some(0x5fff));
    boot_pvh(&image, &BootConfig::default())
        .expect("a segment that ends where the boot data begins should boot");
}

#[test]
fn load_segment_starting_just_after_the_boot_data_is_accepted() {
    let image = elf_image(0x7000, &[0xf4], 0, Some(0x7000));
    boot_pvh(&image, &BootConfig::default())
        .expect("a segment that starts where the boot data ends should boot");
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
            VmmError::Load(ElfLoadError::Write { address, error: KvmError::GuestRange { .. } })
                if *address == u64::from(LOAD_ADDRESS)
        ),
        "the loader should fail to write the segment at the load address, got {error:?}"
    );
}

#[test]
fn load_failure_reports_the_loader_error_as_its_source() {
    let image = pvh_image(&[0xf4], 0);
    let config = config_with_memory(usize::try_from(LOAD_ADDRESS).expect("load address fits"));
    let error = boot_pvh(&image, &config)
        .expect_err("a segment that starts at the end of guest RAM should not be written");
    assert_eq!(
        error.to_string(),
        "could not load the guest image into guest RAM",
        "the boot error should name the load step"
    );
    let loader = error
        .source()
        .expect("the loader error should be the source");
    assert_eq!(
        loader.to_string(),
        "could not write guest memory at 0x100000",
        "the loader error should name the failing guest-physical address"
    );
    assert!(
        loader
            .source()
            .is_some_and(|kvm| kvm.to_string().contains("not inside one memory slot")),
        "the KVM range error should be the loader error's source"
    );
}

#[test]
fn second_segment_past_the_end_of_guest_ram_is_rejected() {
    // The code fits in 16 MiB of RAM, but the data segment at 32 MiB does not.
    const DATA: u64 = 0x200_0000;
    let code = SegmentSpec {
        address: u64::from(LOAD_ADDRESS),
        flags: PF_R | PF_X,
        data: &[0xf4],
        bss: 0,
    };
    let data = SegmentSpec {
        address: DATA,
        flags: PF_R | PF_W,
        data: &[1, 2, 3, 4],
        bss: 0,
    };
    let image = elf_with_segments(u64::from(LOAD_ADDRESS), &[code, data], Some(LOAD_ADDRESS));
    let error = boot_pvh(&image, &BootConfig::default())
        .expect_err("a data segment outside guest RAM should not be written");
    assert!(
        matches!(
            &error,
            VmmError::Load(ElfLoadError::Write {
                address: DATA,
                error: KvmError::GuestRange { .. }
            })
        ),
        "the loader should fail at the data segment's address, got {error:?}"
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
            VmmError::Load(ElfLoadError::Zero { address, error: KvmError::GuestRange { .. } })
                if *address == u64::from(LOAD_ADDRESS) + 1
        ),
        "the loader should fail to zero the bss just after the code, got {error:?}"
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
fn guest_that_never_halts_reports_the_exit_limit_in_its_message() {
    let image = pvh_image(&CONSOLE_LOOP, 0);
    let config = BootConfig {
        max_exits: 10,
        ..BootConfig::default()
    };
    let error =
        boot_pvh(&image, &config).expect_err("a guest that loops forever should be stopped");
    assert_eq!(
        error.to_string(),
        "guest did not stop within 10 vCPU exits",
        "the error should name the exit budget"
    );
}

#[test]
fn guest_fault_after_loading_an_empty_idt_shuts_down() {
    // lidt [DESCRIPTOR]; ud2; DESCRIPTOR: limit 0, base 0. With the guest's empty IDT in place of
    // the monitor's, the #UD cannot be delivered, so the vCPU triple-faults.
    let mut code = vec![0x0f, 0x01, 0x1d];
    code.extend((LOAD_ADDRESS + 9).to_le_bytes());
    code.extend([0x0f, 0x0b, 0, 0, 0, 0, 0, 0]);
    let image = pvh_image(&code, 0);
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
