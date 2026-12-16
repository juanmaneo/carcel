//! Checks the monitor's device model: the debug-exit port stops the guest with a structured exit,
//! and port I/O or MMIO that no device serves fails the boot with a typed error.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use common::{LOAD_ADDRESS, pvh_image};
use minivm_vmm::{
    BootConfig, CONSOLE_PORT, DEBUG_EXIT_PORT, StopReason, Stopped, VmmError, boot_pvh,
};

/// `mov dx, 0x501`: selects the debug-exit port.
const SELECT_EXIT_PORT: [u8; 4] = [0x66, 0xba, 0x01, 0x05];

/// `mov dx, 0xe9`: selects the console port.
const SELECT_CONSOLE_PORT: [u8; 4] = [0x66, 0xba, 0xe9, 0x00];

/// Guest-physical address beyond the default 16 MiB of RAM.
const UNBACKED: u32 = 0x200_0000;

fn boot(code: &[u8]) -> Result<Stopped, VmmError> {
    boot_pvh(&pvh_image(code, 0), &BootConfig::default())
}

#[test]
fn ports_are_the_qemu_style_debug_console_and_debug_exit_ports() {
    assert_eq!(
        (CONSOLE_PORT, DEBUG_EXIT_PORT),
        (0xe9, 0x501),
        "the console and debug-exit ports should keep their documented numbers"
    );
}

#[test]
fn hlt_stops_the_guest_with_the_halt_reason() {
    let stopped = boot(&[0xf4]).expect("a guest that executes hlt should stop cleanly");
    assert_eq!(
        (stopped.reason(), stopped.exits()),
        (StopReason::Halt, 1),
        "hlt should stop the guest after one exit with the Halt reason"
    );
}

#[test]
fn byte_write_to_the_debug_exit_port_stops_the_guest_with_its_code() {
    let mut code = SELECT_EXIT_PORT.to_vec();
    code.extend([0xb0, 42, 0xee, 0xf4]); // mov al, 42; out dx, al; hlt
    let stopped = boot(&code).expect("a debug-exit write should stop the guest cleanly");
    assert_eq!(
        (stopped.reason(), stopped.exits()),
        (StopReason::DebugExit { code: 42 }, 1),
        "the first exit should stop the guest with code 42, before the hlt"
    );
}

#[test]
fn word_write_to_the_debug_exit_port_reports_a_16_bit_code() {
    let mut code = SELECT_EXIT_PORT.to_vec();
    code.extend([0x66, 0xb8, 0x34, 0x12, 0x66, 0xef, 0xf4]); // mov ax, 0x1234; out dx, ax; hlt
    let stopped = boot(&code).expect("a 2-byte debug-exit write should stop the guest cleanly");
    assert_eq!(
        stopped.reason(),
        StopReason::DebugExit { code: 0x1234 },
        "a 2-byte write should report its little-endian value"
    );
}

#[test]
fn dword_write_to_the_debug_exit_port_reports_a_32_bit_code() {
    let mut code = SELECT_EXIT_PORT.to_vec();
    code.extend([0xb8, 0xef, 0xbe, 0xad, 0xde, 0xef, 0xf4]); // mov eax, 0xdeadbeef; out dx, eax
    let stopped = boot(&code).expect("a 4-byte debug-exit write should stop the guest cleanly");
    assert_eq!(
        stopped.reason(),
        StopReason::DebugExit { code: 0xdead_beef },
        "a 4-byte write should report its little-endian value"
    );
}

#[test]
fn string_write_to_the_debug_exit_port_reports_its_first_access() {
    // mov esi, DATA; mov ecx, 2; rep outsb; hlt; DATA: 7, 9
    let mut code = SELECT_EXIT_PORT.to_vec();
    let data = LOAD_ADDRESS + 17;
    code.push(0xbe);
    code.extend(data.to_le_bytes());
    code.extend([0xb9, 0x02, 0x00, 0x00, 0x00, 0xf3, 0x6e, 0xf4, 7, 9]);
    let stopped = boot(&code).expect("a string debug-exit write should stop the guest cleanly");
    assert_eq!(
        stopped.reason(),
        StopReason::DebugExit { code: 7 },
        "only the first byte of a rep outsb should become the exit code"
    );
}

#[test]
fn debug_exit_returns_earlier_console_output_and_stops_before_later_code() {
    let mut code = SELECT_CONSOLE_PORT.to_vec();
    code.extend([0xb0, b'o', 0xee, 0xb0, b'k', 0xee]); // out 'o'; out 'k'
    code.extend(SELECT_EXIT_PORT);
    code.extend([0x31, 0xc0, 0xee]); // xor eax, eax; out dx, al
    code.extend(SELECT_CONSOLE_PORT);
    code.extend([0xb0, b'!', 0xee, 0xf4]); // out '!'; hlt
    let stopped = boot(&code).expect("the guest should print and then exit cleanly");
    assert_eq!(
        stopped.console(),
        b"ok",
        "the console should hold the output before the exit and nothing after it"
    );
    assert_eq!(
        (stopped.reason(), stopped.exits()),
        (StopReason::DebugExit { code: 0 }, 3),
        "two console writes and the debug exit should be the only exits"
    );
}

#[test]
fn read_from_the_debug_exit_port_is_unhandled() {
    let mut code = SELECT_EXIT_PORT.to_vec();
    code.extend([0xec, 0xf4]); // in al, dx; hlt
    let error = boot(&code).expect_err("the debug-exit port is write-only");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortRead {
                port: 0x501,
                size: 1
            }
        ),
        "an in from the debug-exit port should fail with UnhandledPortRead, got {error:?}"
    );
}

#[test]
fn read_from_a_port_without_a_device_is_a_typed_error() {
    // in al, dx with dx = 0
    let error = boot(&[0xec, 0xf4]).expect_err("a read from port 0 should not be served");
    assert!(
        matches!(&error, VmmError::UnhandledPortRead { port: 0, size: 1 }),
        "an in from port 0 should fail with UnhandledPortRead, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "guest read I/O port 0x0 with a 1-byte access, but no device serves it",
        "the error should name the port and access size"
    );
}

#[test]
fn write_to_a_port_without_a_device_is_a_typed_error() {
    // mov dx, 0x80; out dx, al (al = 0); hlt
    let error = boot(&[0x66, 0xba, 0x80, 0x00, 0xee, 0xf4])
        .expect_err("a write to port 0x80 should not be served");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortWrite { port: 0x80, size: 1, data } if data == &[0]
        ),
        "an out to port 0x80 should fail with UnhandledPortWrite carrying one zero byte, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "guest wrote I/O port 0x80 with 1-byte accesses, but no device serves it",
        "the error should name the port and access size"
    );
}

#[test]
fn read_outside_guest_ram_is_a_typed_mmio_error() {
    // mov eax, [UNBACKED]; hlt
    let mut code = vec![0xa1];
    code.extend(UNBACKED.to_le_bytes());
    code.push(0xf4);
    let error = boot(&code).expect_err("a read outside RAM should not be served");
    assert!(
        matches!(&error, VmmError::UnhandledMmioRead { address, len: 4 } if *address == u64::from(UNBACKED)),
        "a dword read at 32 MiB should fail with UnhandledMmioRead, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "guest read guest-physical address 0x2000000 with a 4-byte access, but it is neither RAM \
         nor a device",
        "the error should name the address and access size"
    );
}

#[test]
fn write_outside_guest_ram_is_a_typed_mmio_error() {
    // mov eax, 0x11223344; mov [UNBACKED], eax; hlt
    let mut code = vec![0xb8, 0x44, 0x33, 0x22, 0x11, 0xa3];
    code.extend(UNBACKED.to_le_bytes());
    code.push(0xf4);
    let error = boot(&code).expect_err("a write outside RAM should not be served");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledMmioWrite { address, data }
                if *address == u64::from(UNBACKED) && data == &[0x44, 0x33, 0x22, 0x11]
        ),
        "a dword write at 32 MiB should fail with UnhandledMmioWrite carrying its bytes, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "guest wrote guest-physical address 0x2000000 with a 4-byte access, but it is neither RAM \
         nor a device",
        "the error should name the address and access size"
    );
}

#[test]
fn exit_budget_applies_before_the_debug_exit_is_reached() {
    let mut code = SELECT_CONSOLE_PORT.to_vec();
    code.extend([0xee, 0xee]); // two console writes
    code.extend(SELECT_EXIT_PORT);
    code.extend([0xee, 0xf4]); // debug exit; hlt
    let config = BootConfig {
        max_exits: 2,
        ..BootConfig::default()
    };
    let error = boot_pvh(&pvh_image(&code, 0), &config)
        .expect_err("the debug exit is the third exit, past a budget of two");
    assert!(
        matches!(&error, VmmError::ExitLimit { limit: 2 }),
        "the exit budget should stop the guest before its debug exit, got {error:?}"
    );
}
