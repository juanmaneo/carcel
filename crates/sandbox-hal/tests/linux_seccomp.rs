#![cfg(target_os = "linux")]

//! A seccomp filter cannot be lifted once installed, so each scenario re-runs this test binary
//! and the ignored `child_entry` test installs the filter in its own process. The child prints
//! `scenario-ok:<name>` only after its checks pass, so a scenario that never ran cannot pass.

use sandbox_hal::{Syscall, close_inherited_descriptors, deny_syscalls};
use std::env;
use std::io::ErrorKind;
use std::num::{NonZeroU16, TryFromIntError};
use std::process::{Command, Output};

const SCENARIO_ENV: &str = "CARCEL_HAL_SCENARIO";
const CHILD_TEST: &str = "child_entry";
const DONE_PREFIX: &str = "scenario-ok:";

/// `ENOSYS` and `EINVAL` are 38 and 22 on x86_64 and aarch64, the only architectures the filter
/// is built for.
const ENOSYS: u16 = 38;
const EINVAL: i32 = 22;

const ALL_SYSCALLS: [Syscall; 49] = [
    Syscall::Openat2,
    Syscall::Mount,
    Syscall::Umount2,
    Syscall::PivotRoot,
    Syscall::Chroot,
    Syscall::MoveMount,
    Syscall::OpenTree,
    Syscall::MountSetattr,
    Syscall::Fsopen,
    Syscall::Fsconfig,
    Syscall::Fsmount,
    Syscall::Fspick,
    Syscall::OpenByHandleAt,
    Syscall::Unshare,
    Syscall::Setns,
    Syscall::Bpf,
    Syscall::PerfEventOpen,
    Syscall::Userfaultfd,
    Syscall::Ptrace,
    Syscall::ProcessVmReadv,
    Syscall::ProcessVmWritev,
    Syscall::PidfdOpen,
    Syscall::PidfdGetfd,
    Syscall::Kcmp,
    Syscall::Keyctl,
    Syscall::AddKey,
    Syscall::RequestKey,
    Syscall::KexecLoad,
    Syscall::KexecFileLoad,
    Syscall::InitModule,
    Syscall::FinitModule,
    Syscall::DeleteModule,
    Syscall::Reboot,
    Syscall::Syslog,
    Syscall::IoUringSetup,
    Syscall::IoUringEnter,
    Syscall::IoUringRegister,
    Syscall::Settimeofday,
    Syscall::ClockSettime,
    Syscall::ClockAdjtime,
    Syscall::Adjtimex,
    Syscall::Sethostname,
    Syscall::Setdomainname,
    Syscall::Acct,
    Syscall::Swapon,
    Syscall::Swapoff,
    Syscall::Quotactl,
    Syscall::CloseRange,
    Syscall::Prctl,
];

fn enosys() -> NonZeroU16 {
    NonZeroU16::new(ENOSYS).expect("ENOSYS is non-zero")
}

fn child_command(scenario: &str) -> Command {
    let mut command =
        Command::new(env::current_exe().expect("the test binary path should be known"));
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(SCENARIO_ENV, scenario);
    command
}

fn assert_scenario_ran(scenario: &str) {
    let output: Output = child_command(scenario)
        .output()
        .expect("the test binary should start");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "scenario `{scenario}` failed; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains(&format!("{DONE_PREFIX}{scenario}")),
        "scenario `{scenario}` did not reach its end; stdout:\n{stdout}"
    );
}

/// Runs one scenario in this process. Each scenario installs filters that cannot be removed, so
/// only the re-executed child calls this.
#[test]
#[ignore = "re-executed by the scenario tests with CARCEL_HAL_SCENARIO set"]
fn child_entry() {
    let scenario = env::var(SCENARIO_ENV)
        .unwrap_or_else(|err| panic!("`{SCENARIO_ENV}` must name a scenario: {err}"));
    match scenario.as_str() {
        "close_range_enosys" => close_range_enosys(),
        "prctl_denied" => prctl_denied(),
        "all_syscalls_denied" => all_syscalls_denied(),
        "too_many_instructions" => too_many_instructions(),
        "too_long_for_length_field" => too_long_for_length_field(),
        "inherited_close_range" => inherited_close_range(),
        "expect_inherited_close_range" => expect_close_range_denied(),
        "other_syscalls_allowed" => other_syscalls_allowed(),
        other => panic!("unknown scenario `{other}`"),
    }
    println!("{DONE_PREFIX}{scenario}");
}

fn expect_close_range_denied() {
    let error = close_inherited_descriptors().expect_err("close_range should be denied");
    assert_eq!(error.raw_os_error(), Some(i32::from(ENOSYS)));
}

fn close_range_enosys() {
    deny_syscalls(&[Syscall::CloseRange], enosys()).expect("the filter should install");
    expect_close_range_denied();
}

fn prctl_denied() {
    deny_syscalls(&[Syscall::Prctl], enosys()).expect("prctl is allowed until its filter exists");
    let error = deny_syscalls(&[Syscall::CloseRange], enosys())
        .expect_err("setting no_new_privs needs prctl, which is now denied");
    assert_eq!(error.raw_os_error(), Some(i32::from(ENOSYS)));
    close_inherited_descriptors().expect("close_range is not denied by a failed install");
}

fn all_syscalls_denied() {
    deny_syscalls(&ALL_SYSCALLS, enosys()).expect("all listed syscalls should fit one filter");
    expect_close_range_denied();
}

fn too_many_instructions() {
    let syscalls = vec![Syscall::CloseRange; 2100];
    let error = deny_syscalls(&syscalls, enosys())
        .expect_err("the kernel rejects a filter over 4096 instructions");
    assert_eq!(error.raw_os_error(), Some(EINVAL));
}

fn too_long_for_length_field() {
    let syscalls = vec![Syscall::CloseRange; 40_000];
    let error = deny_syscalls(&syscalls, enosys())
        .expect_err("a filter over u16::MAX instructions cannot be encoded");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(
        error
            .get_ref()
            .is_some_and(|source| source.downcast_ref::<TryFromIntError>().is_some()),
        "the source should be the length conversion error, got {error:?}"
    );
}

/// The filter is inherited across `fork` and `exec`, so a grandchild sees the denial too.
fn inherited_close_range() {
    deny_syscalls(&[Syscall::CloseRange], enosys()).expect("the filter should install");
    let output = child_command("expect_inherited_close_range")
        .output()
        .expect("the grandchild should start");
    assert!(
        output.status.success(),
        "the grandchild did not see the inherited denial; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn other_syscalls_allowed() {
    deny_syscalls(&[Syscall::CloseRange], enosys()).expect("the filter should install");
    let status = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .status()
        .expect("sh should start under a filter that denies only close_range");
    assert!(status.success(), "sh should exit 0, got {status}");
}

#[test]
fn denied_close_range_returns_the_configured_errno() {
    assert_scenario_ran("close_range_enosys");
}

#[test]
fn denying_prctl_blocks_later_filters_but_not_other_calls() {
    assert_scenario_ran("prctl_denied");
}

#[test]
fn every_listed_syscall_fits_one_filter() {
    assert_scenario_ran("all_syscalls_denied");
}

#[test]
fn filter_over_the_kernel_limit_is_rejected() {
    assert_scenario_ran("too_many_instructions");
}

#[test]
fn filter_over_the_length_field_is_rejected_before_the_kernel() {
    assert_scenario_ran("too_long_for_length_field");
}

#[test]
fn denial_is_inherited_by_child_processes() {
    assert_scenario_ran("inherited_close_range");
}

#[test]
fn unlisted_syscalls_still_run() {
    assert_scenario_ran("other_syscalls_allowed");
}
