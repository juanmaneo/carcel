//! Checks the monitor's virtual timer: a guest that installs its own IDT and halts with
//! interrupts enabled is woken by the timer vector, up to the configured count.
//!
//! Every guest here is built by [`timer_guest`]: it writes an IDT gate for the timer vector into
//! guest RAM, loads it, zeroes `ebx`, enables interrupts, and runs the caller's tail. The handler
//! increments `ebx` and returns, so `ebx` counts the interrupts the guest has taken.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use std::num::NonZeroU16;

use common::{LOAD_ADDRESS, expect_scenario, pvh_image, run_child};
use minivm_vmm::{BootConfig, StopReason, TIMER_VECTOR, VmmError, boot_pvh};
use sandbox_hal::deny_ioctl;
use sandbox_hal::kvm::{KvmError, Request};

/// Set on each child process to the scenario that the parent asked it to run.
const SCENARIO_VARIABLE: &str = "MINIVM_VMM_INTERRUPT_SCENARIO";

/// `KVM_INTERRUPT` is `_IOW(0xAE, 0x86, struct kvm_interrupt)`, a 4-byte structure.
const INTERRUPT: u32 = 0x4004_AE86;

/// Guest-physical address of the IDT that the guest builds in plain RAM.
const IDT_GPA: u32 = 0x8000;
/// Offset of the interrupt handler from [`LOAD_ADDRESS`].
const HANDLER_OFFSET: usize = 0x100;
/// Offset of the 6-byte `lidt` operand from [`LOAD_ADDRESS`].
const IDT_POINTER_OFFSET: usize = 0x108;

fn mov_dword(address: u32, value: u32) -> Vec<u8> {
    let mut code = vec![0xc7, 0x05]; // mov dword [address], value
    code.extend(address.to_le_bytes());
    code.extend(value.to_le_bytes());
    code
}

/// Returns a guest that installs a handler for [`TIMER_VECTOR`], clears `ebx`, executes `sti`,
/// and then runs `tail`, which must be shorter than 0xd0 bytes.
fn timer_guest(tail: &[u8]) -> Vec<u8> {
    let handler = LOAD_ADDRESS + u32::try_from(HANDLER_OFFSET).expect("the offset fits");
    let gate = IDT_GPA + u32::from(TIMER_VECTOR) * 8;
    let pointer = LOAD_ADDRESS + u32::try_from(IDT_POINTER_OFFSET).expect("the offset fits");
    let mut code = Vec::new();
    // An interrupt gate to the handler: low offset and code selector 0x08, then the high offset
    // and the present ring-0 32-bit interrupt gate type.
    code.extend(mov_dword(gate, 0x0008_0000 | (handler & 0xffff)));
    code.extend(mov_dword(gate + 4, (handler & 0xffff_0000) | 0x8e00));
    code.extend([0x0f, 0x01, 0x1d]); // lidt [pointer]
    code.extend(pointer.to_le_bytes());
    code.extend([0x31, 0xdb, 0xfb]); // xor ebx, ebx; sti
    code.extend(tail);
    assert!(
        code.len() < HANDLER_OFFSET,
        "the guest setup and tail should fit"
    );
    code.resize(HANDLER_OFFSET, 0);
    code.extend([0x43, 0xcf]); // inc ebx; iretd
    code.resize(IDT_POINTER_OFFSET, 0);
    let limit = u16::try_from((u32::from(TIMER_VECTOR) + 1) * 8 - 1).expect("the limit fits");
    code.extend(limit.to_le_bytes());
    code.extend(IDT_GPA.to_le_bytes());
    code
}

/// Writes `bl` to the console port and halts.
const REPORT_EBX_AND_HALT: [u8; 8] = [
    0x66, 0xba, 0xe9, 0x00, // mov dx, 0xe9
    0x88, 0xd8, // mov al, bl
    0xee, // out dx, al
    0xf4, // hlt
];

fn config(timer_interrupts: u32) -> BootConfig {
    BootConfig {
        timer_interrupts,
        ..BootConfig::default()
    }
}

#[test]
fn each_hlt_with_interrupts_enabled_takes_one_timer_interrupt() {
    let mut tail = vec![0xf4; 3];
    tail.extend(REPORT_EBX_AND_HALT);
    let stopped = boot_pvh(&pvh_image(&timer_guest(&tail), 0), &config(3))
        .expect("a guest with a timer handler should boot");
    assert_eq!(
        stopped.console(),
        [3],
        "the handler should have run once per timer interrupt"
    );
    assert_eq!(
        stopped.interrupts(),
        3,
        "three interrupts should be reported"
    );
    assert_eq!(
        stopped.reason(),
        StopReason::Halt,
        "the hlt after the last interrupt should stop the guest"
    );
    assert_eq!(
        stopped.exits(),
        5,
        "three waking hlts, one console write, and the final hlt are five exits"
    );
}

#[test]
fn hlt_after_the_budget_is_spent_stops_the_guest() {
    let mut tail = vec![0xf4; 2];
    tail.extend(REPORT_EBX_AND_HALT);
    let stopped = boot_pvh(&pvh_image(&timer_guest(&tail), 0), &config(1))
        .expect("a guest with a timer handler should boot");
    assert_eq!(
        stopped.console(),
        [],
        "the second hlt should stop the guest before its console write"
    );
    assert_eq!(
        stopped.interrupts(),
        1,
        "only the budget should be delivered"
    );
    assert_eq!(
        stopped.reason(),
        StopReason::Halt,
        "the hlt without budget should stop the guest"
    );
}

#[test]
fn hlt_stops_the_guest_when_no_timer_interrupts_are_configured() {
    let stopped = boot_pvh(&pvh_image(&timer_guest(&[0xf4]), 0), &BootConfig::default())
        .expect("a guest with a timer handler should boot");
    assert_eq!(
        stopped.interrupts(),
        0,
        "no interrupt should be delivered by default"
    );
    assert_eq!(
        stopped.reason(),
        StopReason::Halt,
        "hlt should stop the guest by default"
    );
}

#[test]
fn hlt_with_interrupts_disabled_stops_the_guest_despite_the_budget() {
    let stopped = boot_pvh(&pvh_image(&timer_guest(&[0xfa, 0xf4]), 0), &config(5)) // cli; hlt
        .expect("a guest with a timer handler should boot");
    assert_eq!(
        stopped.interrupts(),
        0,
        "a guest that cannot take an interrupt should not be sent one"
    );
    assert_eq!(
        stopped.reason(),
        StopReason::Halt,
        "a hlt that nothing can wake should stop the guest"
    );
}

#[test]
fn timer_interrupts_count_against_the_exit_limit() {
    // sti is in the setup; this tail halts forever: hlt; jmp -3.
    let tail = [0xf4, 0xeb, 0xfd];
    let bounded = BootConfig {
        max_exits: 10,
        timer_interrupts: u32::MAX,
        ..BootConfig::default()
    };
    let error = boot_pvh(&pvh_image(&timer_guest(&tail), 0), &bounded)
        .expect_err("a guest that idles forever should hit the exit limit");
    assert!(
        matches!(error, VmmError::ExitLimit { limit: 10 }),
        "the exit limit should end an endless idle loop, got {error:?}"
    );
}

#[test]
fn interrupt_without_a_guest_gate_reports_general_protection() {
    // The guest never installs an IDT, so the monitor's 32-vector IDT cannot take vector 0x20.
    let image = pvh_image(&[0xfb, 0xf4], 0); // sti; hlt
    let error =
        boot_pvh(&image, &config(1)).expect_err("an interrupt with no gate should fail the boot");
    // Index << 3, the IDT bit, and the EXT bit that marks an external event.
    let entry = u32::from(TIMER_VECTOR) * 8 + 0b11;
    assert!(
        matches!(
            &error,
            VmmError::GuestException { vector: 13, error_code, instruction_pointer }
                if *error_code == entry && *instruction_pointer == LOAD_ADDRESS + 2
        ),
        "vector 0x20 should be reported as #GP naming IDT entry 0x20, got {error:?}"
    );
}

#[test]
fn refused_interrupt_injection_is_reported_as_a_typed_error() {
    run_child(SCENARIO_VARIABLE, "child_refused_interrupt", "interrupt");
}

#[test]
#[ignore = "runs only as a child process started by its parent test"]
fn child_refused_interrupt() {
    expect_scenario(SCENARIO_VARIABLE, "interrupt");
    let denied =
        NonZeroU16::new(u16::try_from(libc::EPERM).expect("errno fits")).expect("EPERM is nonzero");
    deny_ioctl(INTERRUPT, denied).expect("the filter should install");
    let error = boot_pvh(&pvh_image(&[0xfb, 0xf4], 0), &config(1))
        .expect_err("a refused KVM_INTERRUPT should fail the boot");
    assert!(
        matches!(
            &error,
            VmmError::Kvm(KvmError::Ioctl { request: Request::Interrupt, source })
                if source.raw_os_error() == Some(libc::EPERM)
        ),
        "the refused request should be reported as Interrupt with EPERM, got {error:?}"
    );
}
