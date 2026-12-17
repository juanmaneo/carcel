//! Checks the transmit-only 16550A-style UART at `0x3F8..=0x3FF`: transmitted bytes join the
//! console, the line status register reports an empty transmitter, other registers read zero and
//! ignore writes, and accesses the UART does not serve fail the boot with a typed error.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use common::{LOAD_ADDRESS, pvh_image};
use minivm_vmm::{BootConfig, CONSOLE_PORT, StopReason, Stopped, UART_PORT, VmmError, boot_pvh};

const LINE_CONTROL_PORT: u16 = 0x3fb;
const LINE_STATUS_PORT: u16 = 0x3fd;
const DEBUG_EXIT_PORT: u16 = 0x501;

/// `hlt`.
const HLT: u8 = 0xf4;

fn boot(code: &[u8]) -> Result<Stopped, VmmError> {
    boot_pvh(&pvh_image(code, 0), &BootConfig::default())
}

/// `mov dx, port`.
fn select(port: u16) -> Vec<u8> {
    let [low, high] = port.to_le_bytes();
    vec![0x66, 0xba, low, high]
}

/// `mov dx, port; mov al, byte; out dx, al`.
fn out_byte(port: u16, byte: u8) -> Vec<u8> {
    let mut code = select(port);
    code.extend([0xb0, byte, 0xee]);
    code
}

/// `mov dx, port; in al, dx`.
fn in_byte(port: u16) -> Vec<u8> {
    let mut code = select(port);
    code.push(0xec);
    code
}

/// Writes `text` one byte at a time to `port`, then halts.
fn print_then_halt(port: u16, text: &[u8]) -> Vec<u8> {
    let mut code = select(port);
    for byte in text {
        code.extend([0xb0, *byte, 0xee]);
    }
    code.push(HLT);
    code
}

/// `mov dx, 0x501; out dx, al`: stops the guest with `al` as the exit code.
fn exit_with_al() -> Vec<u8> {
    let mut code = select(DEBUG_EXIT_PORT);
    code.push(0xee);
    code
}

fn exit_code(stopped: &Stopped) -> u32 {
    match stopped.reason() {
        StopReason::DebugExit { code } => code,
        other => panic!("the guest should stop through the debug-exit port, not {other:?}"),
    }
}

#[test]
fn uart_port_is_the_legacy_com1_base() {
    assert_eq!(UART_PORT, 0x3f8, "the UART should keep its COM1 base port");
}

#[test]
fn bytes_written_to_the_transmit_register_become_console_output() {
    let stopped = boot(&print_then_halt(UART_PORT, b"hello uart"))
        .expect("a guest that writes to the UART and halts should stop cleanly");
    assert_eq!(
        stopped.console(),
        b"hello uart",
        "every byte written to the transmit register should reach the console in order"
    );
    assert_eq!(
        (stopped.reason(), stopped.exits()),
        (StopReason::Halt, 11),
        "ten writes and the hlt should be the only exits"
    );
}

#[test]
fn string_write_to_the_transmit_register_becomes_console_output() {
    // jmp short over 4 bytes; DATA: "abcd"; mov esi, DATA; mov ecx, 4; mov dx, 0x3f8; rep outsb; hlt
    let mut code = vec![0xeb, 0x04, b'a', b'b', b'c', b'd', 0xbe];
    code.extend((LOAD_ADDRESS + 2).to_le_bytes());
    code.extend([0xb9, 0x04, 0x00, 0x00, 0x00]);
    code.extend(select(UART_PORT));
    code.extend([0xf3, 0x6e, HLT]);
    let stopped = boot(&code).expect("a string write to the UART should stop cleanly");
    assert_eq!(
        stopped.console(),
        b"abcd",
        "each byte of a rep outsb should be transmitted"
    );
}

#[test]
fn uart_and_debug_console_share_one_ordered_buffer() {
    let mut code = out_byte(CONSOLE_PORT, b'a');
    code.extend(out_byte(UART_PORT, b'b'));
    code.extend(out_byte(CONSOLE_PORT, b'c'));
    code.extend(out_byte(UART_PORT, b'd'));
    code.push(HLT);
    let stopped = boot(&code).expect("both console paths should work in one guest");
    assert_eq!(
        stopped.console(),
        b"abcd",
        "output from both ports should be interleaved in the order it was written"
    );
}

#[test]
fn line_status_reports_an_empty_transmitter() {
    let mut code = in_byte(LINE_STATUS_PORT);
    code.extend(exit_with_al());
    let stopped = boot(&code).expect("reading the line status register should be served");
    assert_eq!(
        exit_code(&stopped),
        0x60,
        "line status should report the holding register and the transmitter empty"
    );
}

#[test]
fn guest_that_polls_line_status_before_each_byte_prints_its_text() {
    // poll: in al, dx; test al, 0x20; jz poll; then send the byte through the data port.
    let mut code = Vec::new();
    for byte in *b"ok" {
        code.extend(select(LINE_STATUS_PORT));
        code.extend([0xec, 0xa8, 0x20, 0x74, 0xfb]);
        code.extend(out_byte(UART_PORT, byte));
    }
    code.push(HLT);
    let stopped = boot(&code).expect("a polling guest should finish");
    assert_eq!(
        (stopped.console(), stopped.exits()),
        (b"ok".as_slice(), 5),
        "the guest should see the transmitter ready on its first poll: two polls, two writes, one hlt"
    );
}

#[test]
fn string_read_of_line_status_fills_every_byte() {
    // jmp short over 4 bytes; BUF: ff ff ff ff; mov edi, BUF; mov ecx, 4; mov dx, 0x3fd;
    // rep insb; mov al, [BUF + 3]; exit with al.
    let mut code = vec![0xeb, 0x04, 0xff, 0xff, 0xff, 0xff, 0xbf];
    code.extend((LOAD_ADDRESS + 2).to_le_bytes());
    code.extend([0xb9, 0x04, 0x00, 0x00, 0x00]);
    code.extend(select(LINE_STATUS_PORT));
    code.extend([0xf3, 0x6c, 0xa0]);
    code.extend((LOAD_ADDRESS + 5).to_le_bytes());
    code.extend(exit_with_al());
    let stopped = boot(&code).expect("a string read of the UART should stop cleanly");
    assert_eq!(
        exit_code(&stopped),
        0x60,
        "the last byte of a rep insb should hold the line status"
    );
}

#[test]
fn registers_other_than_line_status_read_zero() {
    // xor ebx, ebx; then or each register's value into bl.
    let mut code = vec![0x31, 0xdb];
    for port in (UART_PORT..=0x3ff).filter(|port| *port != LINE_STATUS_PORT) {
        code.extend(in_byte(port));
        code.extend([0x08, 0xc3]);
    }
    code.extend([0x88, 0xd8]); // mov al, bl
    code.extend(exit_with_al());
    let stopped = boot(&code).expect("reading every UART register should be served");
    assert_eq!(
        exit_code(&stopped),
        0,
        "every register except line status should read zero"
    );
}

#[test]
fn writes_to_other_registers_are_ignored() {
    let mut code = Vec::new();
    for port in (UART_PORT + 1..=0x3ff).filter(|port| *port != LINE_CONTROL_PORT) {
        code.extend(out_byte(port, b'x'));
    }
    code.push(HLT);
    let stopped = boot(&code).expect("writes to other UART registers should be served");
    assert_eq!(
        (stopped.console(), stopped.reason()),
        (b"".as_slice(), StopReason::Halt),
        "only the transmit register should produce console output"
    );
}

#[test]
fn open_divisor_latch_redirects_the_data_port_away_from_transmission() {
    // Program a divisor of 1 with the latch open, close it, then transmit.
    let mut code = out_byte(LINE_CONTROL_PORT, 0x83);
    code.extend(out_byte(UART_PORT, b'D'));
    code.extend(out_byte(UART_PORT + 1, b'E'));
    code.extend(out_byte(LINE_CONTROL_PORT, 0x03));
    code.extend(out_byte(UART_PORT, b'k'));
    code.push(HLT);
    let stopped = boot(&code).expect("a baud-programming guest should run");
    assert_eq!(
        stopped.console(),
        b"k",
        "divisor bytes written with the latch open should not be transmitted"
    );
}

#[test]
fn line_control_without_the_latch_bit_keeps_the_data_port_transmitting() {
    let mut code = out_byte(LINE_CONTROL_PORT, 0x03);
    code.extend(out_byte(UART_PORT, b'k'));
    code.push(HLT);
    let stopped = boot(&code).expect("a guest that sets 8N1 should run");
    assert_eq!(
        stopped.console(),
        b"k",
        "a line control value with bit 7 clear should leave transmission on"
    );
}

#[test]
fn console_bound_counts_uart_and_debug_console_together() {
    let mut code = out_byte(CONSOLE_PORT, b'a');
    code.extend(out_byte(UART_PORT, b'b'));
    code.extend(out_byte(UART_PORT, b'c'));
    code.push(HLT);
    let config = BootConfig {
        max_console_bytes: 2,
        ..BootConfig::default()
    };
    let error = boot_pvh(&pvh_image(&code, 0), &config)
        .expect_err("three console bytes should pass a bound of two");
    assert!(
        matches!(&error, VmmError::ConsoleLimit { limit: 2 }),
        "the third byte, sent through the UART, should hit the console bound, got {error:?}"
    );
}

#[test]
fn uart_output_exactly_at_the_console_bound_is_kept() {
    let config = BootConfig {
        max_console_bytes: 4,
        ..BootConfig::default()
    };
    let stopped = boot_pvh(&pvh_image(&print_then_halt(UART_PORT, b"four"), 0), &config)
        .expect("output equal to the bound should be accepted");
    assert_eq!(
        stopped.console(),
        b"four",
        "all four bytes should be kept at the bound"
    );
}

#[test]
fn string_write_past_the_console_bound_fails() {
    // jmp short over 4 bytes; DATA; mov esi, DATA; mov ecx, 4; mov dx, 0x3f8; rep outsb; hlt
    let mut code = vec![0xeb, 0x04, b'a', b'b', b'c', b'd', 0xbe];
    code.extend((LOAD_ADDRESS + 2).to_le_bytes());
    code.extend([0xb9, 0x04, 0x00, 0x00, 0x00]);
    code.extend(select(UART_PORT));
    code.extend([0xf3, 0x6e, HLT]);
    let config = BootConfig {
        max_console_bytes: 3,
        ..BootConfig::default()
    };
    let error = boot_pvh(&pvh_image(&code, 0), &config)
        .expect_err("four string bytes should pass a bound of three");
    assert!(
        matches!(&error, VmmError::ConsoleLimit { limit: 3 }),
        "a rep outsb past the bound should fail with ConsoleLimit, got {error:?}"
    );
}

#[test]
fn exit_budget_counts_uart_accesses() {
    let config = BootConfig {
        max_exits: 2,
        ..BootConfig::default()
    };
    let error = boot_pvh(&pvh_image(&print_then_halt(UART_PORT, b"abc"), 0), &config)
        .expect_err("three UART writes should pass a budget of two exits");
    assert!(
        matches!(&error, VmmError::ExitLimit { limit: 2 }),
        "the exit budget should apply to UART accesses, got {error:?}"
    );
}

#[test]
fn console_survives_a_debug_exit_after_uart_output() {
    let mut code = out_byte(UART_PORT, b'!');
    code.extend([0xb0, 3]);
    code.extend(exit_with_al());
    let stopped = boot(&code).expect("the guest should print and exit");
    assert_eq!(
        (stopped.console(), exit_code(&stopped)),
        (b"!".as_slice(), 3),
        "the UART output should be returned with the debug-exit code"
    );
}

#[test]
fn word_read_of_a_uart_port_is_unhandled() {
    // mov dx, 0x3fd; in ax, dx
    let mut code = select(LINE_STATUS_PORT);
    code.extend([0x66, 0xed, HLT]);
    let error = boot(&code).expect_err("the UART serves only one-byte accesses");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortRead {
                port: 0x3fd,
                size: 2
            }
        ),
        "a 2-byte read of the UART should fail with UnhandledPortRead, got {error:?}"
    );
}

#[test]
fn word_write_to_a_uart_port_is_unhandled() {
    // mov dx, 0x3f8; mov ax, 0x4241; out dx, ax
    let mut code = select(UART_PORT);
    code.extend([0x66, 0xb8, 0x41, 0x42, 0x66, 0xef, HLT]);
    let error = boot(&code).expect_err("the UART serves only one-byte accesses");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortWrite { port: 0x3f8, size: 2, data } if data == b"AB"
        ),
        "a 2-byte write to the UART should fail with UnhandledPortWrite, got {error:?}"
    );
}

#[test]
fn write_just_below_the_uart_is_unhandled() {
    let mut code = out_byte(0x3f7, b'x');
    code.push(HLT);
    let error = boot(&code).expect_err("port 0x3f7 is not a UART register");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortWrite { port: 0x3f7, size: 1, data } if data == b"x"
        ),
        "a write below the UART range should fail with UnhandledPortWrite, got {error:?}"
    );
}

#[test]
fn write_just_above_the_uart_is_unhandled() {
    let mut code = out_byte(0x400, b'x');
    code.push(HLT);
    let error = boot(&code).expect_err("port 0x400 is not a UART register");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortWrite {
                port: 0x400,
                size: 1,
                ..
            }
        ),
        "a write above the UART range should fail with UnhandledPortWrite, got {error:?}"
    );
}

#[test]
fn read_just_below_the_uart_is_unhandled() {
    let mut code = in_byte(0x3f7);
    code.push(HLT);
    let error = boot(&code).expect_err("port 0x3f7 is not a UART register");
    assert!(
        matches!(
            &error,
            VmmError::UnhandledPortRead {
                port: 0x3f7,
                size: 1
            }
        ),
        "a read below the UART range should fail with UnhandledPortRead, got {error:?}"
    );
}

#[test]
fn write_to_the_second_serial_port_is_unhandled() {
    // COM2 at 0x2f8 is not modelled, so a guest probing it learns that it is absent.
    let mut code = out_byte(0x2f8, b'x');
    code.push(HLT);
    let error = boot(&code).expect_err("COM2 has no device");
    assert!(
        matches!(&error, VmmError::UnhandledPortWrite { port: 0x2f8, .. }),
        "a write to COM2 should fail with UnhandledPortWrite, got {error:?}"
    );
}
