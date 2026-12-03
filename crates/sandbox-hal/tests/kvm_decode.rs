//! Decodes hand-built `kvm_run` areas and checks the API version rule, so every branch of the
//! pure KVM helpers is reached without a guest. The offsets are the `struct kvm_run` layout
//! from `<linux/kvm.h>` on x86_64, and the values are written in native byte order as the
//! kernel writes them.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use sandbox_hal::kvm::{
    Exit, ImmediateExit, KvmError, check_api_version, decode_exit, write_immediate_exit,
};

const HEADER_LEN: usize = 48;
const IMMEDIATE_EXIT: usize = 1;
const EXIT_REASON: usize = 8;
const UNION_WORD: usize = 32;
const IO_DIRECTION: usize = 32;
const IO_SIZE: usize = 33;
const IO_PORT: usize = 34;
const IO_COUNT: usize = 36;
const IO_DATA_OFFSET: usize = 40;

const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_FAIL_ENTRY: u32 = 9;
const KVM_EXIT_INTERNAL_ERROR: u32 = 17;

const DIRECTION_IN: u8 = 0;
const DIRECTION_OUT: u8 = 1;

/// Returns a zeroed run area of `len` bytes whose exit reason is `reason`.
fn run_area(len: usize, reason: u32) -> Vec<u8> {
    let mut run = vec![0; len];
    put(&mut run, EXIT_REASON, &reason.to_ne_bytes());
    run
}

/// Writes `bytes` into `run` at `offset`.
fn put(run: &mut [u8], offset: usize, bytes: &[u8]) {
    run[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// Returns an I/O exit header in a buffer of `len` bytes, with the given fields set.
fn io_run(len: usize, direction: u8, size: u8, port: u16, count: u32, data_offset: u64) -> Vec<u8> {
    let mut run = run_area(len, KVM_EXIT_IO);
    put(&mut run, IO_DIRECTION, &[direction]);
    put(&mut run, IO_SIZE, &[size]);
    put(&mut run, IO_PORT, &port.to_ne_bytes());
    put(&mut run, IO_COUNT, &count.to_ne_bytes());
    put(&mut run, IO_DATA_OFFSET, &data_offset.to_ne_bytes());
    run
}

#[test]
fn supported_api_version_is_accepted() {
    check_api_version(12).expect("version 12 is the supported version");
}

#[test]
fn older_api_version_is_rejected() {
    let error = check_api_version(11).expect_err("version 11 is not the supported version");
    assert!(
        matches!(error, KvmError::ApiVersion { found: 11 }),
        "version 11 should be reported as found, got {error:?}"
    );
}

#[test]
fn newer_api_version_is_rejected() {
    let error = check_api_version(13).expect_err("version 13 is not the supported version");
    assert!(
        matches!(error, KvmError::ApiVersion { found: 13 }),
        "version 13 should be reported as found, got {error:?}"
    );
}

#[test]
fn run_area_shorter_than_its_header_is_rejected() {
    let error = decode_exit(&[0; HEADER_LEN - 1]).expect_err("a 47-byte run area has no header");
    assert!(
        matches!(error, KvmError::RunAreaOutOfBounds),
        "got {error:?}"
    );
}

#[test]
fn hlt_exit_decodes_from_the_header_alone() {
    let exit = decode_exit(&run_area(HEADER_LEN, KVM_EXIT_HLT)).expect("a header is enough");
    assert_eq!(exit, Exit::Hlt);
}

#[test]
fn shutdown_exit_decodes() {
    let exit = decode_exit(&run_area(HEADER_LEN, KVM_EXIT_SHUTDOWN)).expect("a header is enough");
    assert_eq!(exit, Exit::Shutdown);
}

#[test]
fn fail_entry_exit_carries_the_hardware_reason() {
    let mut run = run_area(HEADER_LEN, KVM_EXIT_FAIL_ENTRY);
    put(
        &mut run,
        UNION_WORD,
        &0x1234_5678_9abc_def0u64.to_ne_bytes(),
    );
    let exit = decode_exit(&run).expect("a header is enough");
    assert_eq!(
        exit,
        Exit::FailEntry {
            hardware_reason: 0x1234_5678_9abc_def0
        }
    );
}

#[test]
fn internal_error_exit_carries_the_suberror() {
    let mut run = run_area(HEADER_LEN, KVM_EXIT_INTERNAL_ERROR);
    put(&mut run, UNION_WORD, &7u32.to_ne_bytes());
    let exit = decode_exit(&run).expect("a header is enough");
    assert_eq!(exit, Exit::InternalError { suberror: 7 });
}

#[test]
fn other_exit_reasons_decode_as_unknown() {
    let exit = decode_exit(&run_area(HEADER_LEN, KVM_EXIT_MMIO)).expect("a header is enough");
    assert_eq!(
        exit,
        Exit::Unknown {
            reason: KVM_EXIT_MMIO
        }
    );
}

#[test]
fn port_read_decodes_without_data() {
    let run = io_run(HEADER_LEN, DIRECTION_IN, 2, 0x3f8, 1, 0);
    let exit = decode_exit(&run).expect("an input exit carries no data in the run area");
    assert_eq!(
        exit,
        Exit::IoIn {
            port: 0x3f8,
            size: 2
        }
    );
}

#[test]
fn port_write_copies_its_data_from_the_reported_offset() {
    // Two 2-byte writes whose four data bytes sit at offset 48, so the length is size * count.
    let mut run = io_run(HEADER_LEN + 4, DIRECTION_OUT, 2, 0xe9, 2, HEADER_LEN as u64);
    put(&mut run, HEADER_LEN, b"HIIJ");
    let exit = decode_exit(&run).expect("the data lies inside the run area");
    assert_eq!(
        exit,
        Exit::IoOut {
            port: 0xe9,
            size: 2,
            data: b"HIIJ".to_vec(),
        }
    );
}

#[test]
fn port_write_with_no_data_decodes_to_empty_data() {
    let run = io_run(HEADER_LEN, DIRECTION_OUT, 1, 0xe9, 0, HEADER_LEN as u64);
    let exit = decode_exit(&run).expect("an empty write needs no data");
    assert_eq!(
        exit,
        Exit::IoOut {
            port: 0xe9,
            size: 1,
            data: Vec::new(),
        }
    );
}

#[test]
fn port_write_whose_data_runs_past_the_area_is_rejected() {
    // Three bytes are reported, but only two lie after the header.
    let run = io_run(HEADER_LEN + 2, DIRECTION_OUT, 1, 0xe9, 3, HEADER_LEN as u64);
    let error = decode_exit(&run).expect_err("the data runs past the end of the run area");
    assert!(
        matches!(error, KvmError::RunAreaOutOfBounds),
        "got {error:?}"
    );
}

#[test]
fn port_write_whose_data_offset_is_past_the_area_is_rejected() {
    let run = io_run(HEADER_LEN, DIRECTION_OUT, 1, 0xe9, 0, u64::MAX);
    let error = decode_exit(&run).expect_err("the data offset is outside the run area");
    assert!(
        matches!(error, KvmError::RunAreaOutOfBounds),
        "got {error:?}"
    );
}

#[test]
fn immediate_exit_disabled_clears_only_its_field() {
    let mut run = vec![0xaa; HEADER_LEN + 4];
    run[IMMEDIATE_EXIT] = 1;
    write_immediate_exit(&mut run, ImmediateExit::Disabled).expect("the header fits");
    assert_eq!(run[IMMEDIATE_EXIT], 0, "the field should be cleared");
    assert_eq!(run[0], 0xaa, "the byte before the field is untouched");
    assert_eq!(
        run[IMMEDIATE_EXIT + 1],
        0xaa,
        "the byte after the field is untouched"
    );
    assert_eq!(
        run[HEADER_LEN], 0xaa,
        "bytes after the header are untouched"
    );
}

#[test]
fn immediate_exit_enabled_sets_its_field() {
    let mut run = vec![0; HEADER_LEN];
    write_immediate_exit(&mut run, ImmediateExit::Enabled).expect("the header fits");
    assert_eq!(run[IMMEDIATE_EXIT], 1, "the field should be set");
    assert_eq!(run.iter().filter(|&&byte| byte != 0).count(), 1);
}

#[test]
fn immediate_exit_on_a_short_area_is_rejected() {
    let mut run = vec![0; HEADER_LEN - 1];
    let error = write_immediate_exit(&mut run, ImmediateExit::Enabled)
        .expect_err("a 47-byte run area has no header");
    assert!(
        matches!(error, KvmError::RunAreaOutOfBounds),
        "got {error:?}"
    );
    assert!(
        run.iter().all(|&byte| byte == 0),
        "nothing is written on error"
    );
}
