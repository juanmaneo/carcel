//! Checks the polling UART at `0x3F8..=0x3FF`: console transmission, register probing, bounded
//! loopback reception, per-byte read side effects, and typed errors for unsupported accesses.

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
fn registers_start_empty_with_no_interrupt_pending() {
    let mut code = Vec::new();
    for port in UART_PORT..=0x3ff {
        code.extend(report_register(port));
    }
    code.push(HLT);
    let stopped = boot(&code).expect("reading every UART register should be served");
    assert_eq!(
        stopped.console(),
        [0, 0, 1, 0, 0, 0x60, 0, 0],
        "reset state should expose no received byte, FIFO, or pending interrupt"
    );
}

#[test]
fn writes_to_non_data_registers_do_not_print() {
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
    // Program both divisor bytes with the latch open, close it, then transmit.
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

/// Reports one register through the independent debug console without changing `al`.
fn report_register(port: u16) -> Vec<u8> {
    let mut code = in_byte(port);
    code.extend(select(CONSOLE_PORT));
    code.push(0xee);
    code
}

/// Reads four bytes to spare guest RAM, reports the entire buffer, and halts.
fn read_four_then_halt(port: u16) -> Vec<u8> {
    const BUFFER: u32 = 0x8000;
    let mut code = vec![0xbf]; // mov edi, BUFFER
    code.extend(BUFFER.to_le_bytes());
    code.extend([0xb9, 4, 0, 0, 0]); // mov ecx, 4
    code.extend(select(port));
    code.extend([0xf3, 0x6c, 0xbe]); // rep insb; mov esi, BUFFER
    code.extend(BUFFER.to_le_bytes());
    code.extend([0xb9, 4, 0, 0, 0]);
    code.extend(select(CONSOLE_PORT));
    code.extend([0xf3, 0x6e, HLT]); // rep outsb; hlt
    code
}

#[test]
fn writable_registers_preserve_only_their_defined_bits() {
    let mut code = Vec::new();
    for (port, value) in [(0x3f9, 0xff), (0x3fb, 0x7f), (0x3fc, 0xff), (0x3ff, 0xa5)] {
        code.extend(out_byte(port, value));
        code.extend(report_register(port));
        code.extend(out_byte(port, 0));
        code.extend(report_register(port));
    }
    code.push(HLT);
    let stopped = boot(&code).expect("UART configuration and scratch registers should be writable");
    assert_eq!(
        stopped.console(),
        [0x0f, 0, 0x7f, 0, 0x1f, 0, 0xa5, 0],
        "IER and MCR should mask reserved bits; line control and scratch should round-trip"
    );
}

#[test]
fn divisor_registers_are_separate_from_interrupt_enable_and_data() {
    let mut code = out_byte(0x3f9, 5);
    code.extend(out_byte(LINE_CONTROL_PORT, 0x83));
    code.extend(out_byte(UART_PORT, 0x34));
    code.extend(out_byte(0x3f9, 0x12));
    code.extend(report_register(UART_PORT));
    code.extend(report_register(0x3f9));
    code.extend(out_byte(LINE_CONTROL_PORT, 3));
    code.extend(report_register(0x3f9));
    code.extend(report_register(UART_PORT));
    code.extend(report_register(LINE_CONTROL_PORT));
    code.extend(out_byte(LINE_CONTROL_PORT, 0x83));
    code.extend(report_register(UART_PORT));
    code.extend(report_register(0x3f9));
    code.push(HLT);
    let stopped = boot(&code).expect("the divisor latch should select independent registers");
    assert_eq!(
        stopped.console(),
        [0x34, 0x12, 5, 0, 3, 0x34, 0x12],
        "switching banks should preserve the divisor and interrupt enable without transmitting"
    );
}

#[test]
fn status_register_writes_and_fifo_control_do_not_change_status() {
    let mut code = Vec::new();
    for port in [0x3fa, LINE_STATUS_PORT, 0x3fe] {
        code.extend(out_byte(port, 0xff));
        code.extend(report_register(port));
    }
    code.extend(out_byte(0x3f9, 0x0f));
    code.extend(report_register(0x3fa));
    code.push(HLT);
    let stopped = boot(&code).expect("status writes and FIFO control should be harmless");
    assert_eq!(
        stopped.console(),
        [1, 0x60, 0, 1],
        "status should stay read-only and no FIFO or interrupt should appear when enabled"
    );
}

#[test]
fn loopback_receives_a_byte_once_without_printing_it() {
    let mut code = out_byte(0x3fc, 0x10);
    code.extend(out_byte(UART_PORT, b'L'));
    code.extend(report_register(LINE_STATUS_PORT));
    code.extend(report_register(UART_PORT));
    code.extend(report_register(LINE_STATUS_PORT));
    code.extend(report_register(UART_PORT));
    code.extend(out_byte(0x3fc, 0));
    code.extend(out_byte(UART_PORT, b'!'));
    code.push(HLT);
    let stopped = boot(&code).expect("the standard UART loopback probe should work");
    assert_eq!(
        stopped.console(),
        [0x61, b'L', 0x60, 0, b'!'],
        "loopback should consume its byte once and disabling it should restore transmission"
    );
}

#[test]
fn loopback_modem_inputs_follow_each_control_output() {
    let mut code = Vec::new();
    for control in [0x10, 0x12, 0x11, 0x14, 0x18, 0x1f, 0x0f] {
        code.extend(out_byte(0x3fc, control));
        code.extend(report_register(0x3fe));
    }
    code.push(HLT);
    let stopped = boot(&code).expect("modem inputs should be readable during loopback");
    assert_eq!(
        stopped.console(),
        [0, 0x10, 0x20, 0x40, 0x80, 0xf0, 0],
        "RTS, DTR, OUT1 and OUT2 should map to CTS, DSR, RI and DCD only in loopback"
    );
}

#[test]
fn loopback_overrun_keeps_only_the_latest_byte_and_clears_on_status_read() {
    let mut code = out_byte(0x3fc, 0x10);
    code.extend(out_byte(UART_PORT, b'A'));
    code.extend(out_byte(UART_PORT, b'B'));
    code.extend(report_register(LINE_STATUS_PORT));
    code.extend(report_register(LINE_STATUS_PORT));
    code.extend(report_register(UART_PORT));
    code.extend(report_register(LINE_STATUS_PORT));
    code.push(HLT);
    let stopped = boot(&code).expect("an unread loopback byte should have bounded overrun state");
    assert_eq!(
        stopped.console(),
        [0x63, 0x61, b'B', 0x60],
        "overrun should clear once, keep data ready until consumed, and retain only the latest byte"
    );
}

#[test]
fn divisor_access_does_not_consume_or_replace_loopback_data() {
    let mut code = out_byte(0x3fc, 0x10);
    code.extend(out_byte(UART_PORT, b'A'));
    code.extend(out_byte(LINE_CONTROL_PORT, 0x80));
    code.extend(out_byte(UART_PORT, b'D'));
    code.extend(report_register(UART_PORT));
    code.extend(out_byte(LINE_CONTROL_PORT, 0));
    code.extend(report_register(LINE_STATUS_PORT));
    code.extend(report_register(UART_PORT));
    code.push(HLT);
    let stopped = boot(&code).expect("the divisor bank should take precedence over loopback");
    assert_eq!(
        stopped.console(),
        [b'D', 0x61, b'A'],
        "divisor reads and writes should leave the pending receive byte untouched"
    );
}

#[test]
fn string_read_consumes_the_loopback_byte_only_once() {
    let mut code = out_byte(0x3fc, 0x10);
    code.extend(out_byte(UART_PORT, b'A'));
    code.extend(read_four_then_halt(UART_PORT));
    let stopped = boot(&code).expect("repeated data reads should complete through KVM");
    assert_eq!(
        stopped.console(),
        [b'A', 0, 0, 0],
        "rep insb should consume the receive byte rather than repeat it"
    );
}

#[test]
fn string_read_clears_loopback_overrun_after_the_first_byte() {
    let mut code = out_byte(0x3fc, 0x10);
    code.extend(out_byte(UART_PORT, b'A'));
    code.extend(out_byte(UART_PORT, b'B'));
    code.extend(read_four_then_halt(LINE_STATUS_PORT));
    let stopped = boot(&code).expect("repeated status reads should complete through KVM");
    assert_eq!(
        stopped.console(),
        [0x63, 0x61, 0x61, 0x61],
        "only the first rep insb byte should report the read-to-clear overrun"
    );
}

#[test]
fn loopback_does_not_consume_console_budget() {
    let mut code = out_byte(0x3fc, 0x10);
    code.extend(out_byte(UART_PORT, b'A'));
    code.extend(out_byte(UART_PORT, b'B'));
    code.push(HLT);
    let config = BootConfig {
        max_console_bytes: 0,
        ..BootConfig::default()
    };
    let stopped = boot_pvh(&pvh_image(&code, 0), &config)
        .expect("loopback should work with no console allowance");
    assert_eq!(
        stopped.console(),
        [],
        "loopback bytes should never be sent to the console"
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
