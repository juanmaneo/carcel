//! Checks the monitor's boot-time exception handling: a CPU exception raised before the guest
//! loads its own IDT fails the boot with the vector, error code, and `eip`, and the boot GDT and
//! stack are usable by the guest.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use common::{LOAD_ADDRESS, echo_eax, pvh_image};
use minivm_vmm::{BootConfig, StopReason, VmmError, boot_pvh};

/// Top of the boot stack: the end of the monitor's boot data at 0x6000..0x7000.
const STACK_TOP: u32 = 0x7000;

fn boot_error(code: &[u8]) -> VmmError {
    boot_pvh(&pvh_image(code, 0), &BootConfig::default())
        .expect_err("a guest that raises a CPU exception should fail the boot")
}

#[test]
fn undefined_instruction_reports_vector_6_at_the_faulting_eip() {
    let error = boot_error(&[0x0f, 0x0b]); // ud2
    assert!(
        matches!(
            &error,
            VmmError::GuestException { vector: 6, error_code: 0, instruction_pointer }
                if *instruction_pointer == LOAD_ADDRESS
        ),
        "ud2 should be reported as #UD at the load address, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "guest raised CPU exception 6 with error code 0x0 at eip 0x100000",
        "the error should name the vector, error code, and eip"
    );
}

#[test]
fn divide_by_zero_reports_vector_0_at_the_div() {
    let error = boot_error(&[0x31, 0xc9, 0xf7, 0xf1]); // xor ecx, ecx; div ecx
    assert!(
        matches!(
            &error,
            VmmError::GuestException { vector: 0, error_code: 0, instruction_pointer }
                if *instruction_pointer == LOAD_ADDRESS + 2
        ),
        "a division by zero should be reported as #DE at the div, got {error:?}"
    );
}

#[test]
fn breakpoint_trap_reports_vector_3_after_the_int3() {
    let error = boot_error(&[0xcc]); // int3
    assert!(
        matches!(
            &error,
            VmmError::GuestException { vector: 3, error_code: 0, instruction_pointer }
                if *instruction_pointer == LOAD_ADDRESS + 1
        ),
        "int3 is a trap, so it should be reported as #BP with the next eip, got {error:?}"
    );
}

#[test]
fn bad_segment_load_reports_general_protection_with_the_selector_as_error_code() {
    // mov ax, 0x1234; mov ds, ax: the selector is past the three-entry GDT.
    let error = boot_error(&[0x66, 0xb8, 0x34, 0x12, 0x8e, 0xd8]);
    assert!(
        matches!(
            &error,
            VmmError::GuestException { vector: 13, error_code: 0x1234, instruction_pointer }
                if *instruction_pointer == LOAD_ADDRESS + 4
        ),
        "loading selector 0x1234 should be reported as #GP(0x1234) at the mov, got {error:?}"
    );
}

#[test]
fn software_interrupt_past_the_idt_reports_general_protection_for_its_gate() {
    // int 0x80: the IDT holds only the 32 exception vectors, so the CPU raises #GP with an error
    // code that names IDT entry 0x80 (index << 3 | IDT bit).
    let error = boot_error(&[0xcd, 0x80]);
    assert!(
        matches!(
            &error,
            VmmError::GuestException { vector: 13, error_code: 0x402, instruction_pointer }
                if *instruction_pointer == LOAD_ADDRESS
        ),
        "int 0x80 should be reported as #GP naming IDT entry 0x80, got {error:?}"
    );
}

#[test]
fn guest_starts_with_esp_at_the_top_of_the_boot_stack() {
    let image = pvh_image(&echo_eax(&[0x89, 0xe0]), 0); // mov eax, esp
    let stopped = boot_pvh(&image, &BootConfig::default())
        .expect("the guest that echoes esp should boot and halt");
    assert_eq!(
        stopped.console(),
        STACK_TOP.to_le_bytes(),
        "esp should start at the top of the monitor's boot stack"
    );
}

#[test]
fn guest_can_reload_its_segments_from_the_boot_gdt() {
    // mov ax, 0x10; mov ds, ax; mov ss, ax; jmp 0x08:NEXT; NEXT: hlt
    let next = LOAD_ADDRESS + 15;
    let mut code = vec![0x66, 0xb8, 0x10, 0x00, 0x8e, 0xd8, 0x8e, 0xd0, 0xea];
    code.extend(next.to_le_bytes());
    code.extend([0x08, 0x00, 0xf4]);
    let stopped = boot_pvh(&pvh_image(&code, 0), &BootConfig::default())
        .expect("reloading the entry selectors from the boot GDT should not fault");
    assert_eq!(
        stopped.reason(),
        StopReason::Halt,
        "the guest should reach its hlt after reloading data and code selectors"
    );
}
