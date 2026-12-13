#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // Raw clone syscalls exercise seccomp arguments that std does not expose.

//! Process-policy scenarios run in re-executed test processes because seccomp filters cannot be
//! removed. The policy is installed immediately before the child image is executed.

use sandbox_hal::{Syscall, deny_child_process_creation, deny_namespace_creation, deny_syscalls};
use std::env;
use std::io;
use std::num::NonZeroU16;
use std::{
    os::unix::process::CommandExt,
    process::{Command, Output},
};

const SCENARIO_ENV: &str = "CARCEL_HAL_PROCESS_SCENARIO";
const CHILD_TEST: &str = "child_entry";
const DONE_PREFIX: &str = "process-scenario-ok:";
const EPERM: NonZeroU16 = NonZeroU16::MIN;
const ENOSYS: NonZeroU16 = match NonZeroU16::new(38) {
    Some(errno) => errno,
    None => unreachable!(),
};
const ENOSYS_I32: i32 = 38;
const CLONE_THREAD_FLAG: libc::c_ulong = 0x0001_0000;
const CLONE_SIGHAND_FLAG: libc::c_ulong = 0x0000_0800;
const CLONE_NEWNET_FLAG: libc::c_ulong = 0x4000_0000;
const CLONE_NEWUSER_FLAG: libc::c_ulong = 0x1000_0000;
const CLONE_HIGH_FLAG: libc::c_ulong = 1_u64 << 32;

fn scenario_command(scenario: &str) -> Command {
    let mut command = unrestricted_scenario_command(scenario);
    deny_child_process_creation(&mut command, EPERM);
    command
}

fn namespace_scenario_command(scenario: &str) -> Command {
    let mut command = unrestricted_scenario_command(scenario);
    deny_namespace_creation(&mut command, EPERM);
    command
}

fn unrestricted_scenario_command(scenario: &str) -> Command {
    let mut command = Command::new(env::current_exe().expect("test executable should be known"));
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(SCENARIO_ENV, scenario);
    command
}

fn assert_scenario_ran(scenario: &str, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("{DONE_PREFIX}{scenario}")),
        "scenario `{scenario}` should complete; stdout: {stdout}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn nested_shell_cannot_fork_but_plain_executable_runs() {
    // Without the policy the nested shell runs, so the denial below is caused by the policy. The
    // message is not compared because shells word a failed fork differently (dash: "Cannot fork").
    const NESTED: &str = "sh -c 'echo nested-ran'; true";
    let mut control = Command::new("/bin/sh");
    control.args(["-c", NESTED]);
    let control_output = control.output().expect("control shell should start");
    assert!(
        String::from_utf8_lossy(&control_output.stdout).contains("nested-ran"),
        "without the policy the nested shell should run; stdout: {}",
        String::from_utf8_lossy(&control_output.stdout)
    );

    let mut shell = Command::new("/bin/sh");
    shell.args(["-c", NESTED]);
    deny_child_process_creation(&mut shell, EPERM);
    let output = shell.output().expect("shell should start");
    assert!(!output.status.success(), "the shell must not fork a child");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("nested-ran"),
        "the nested shell must not run; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let mut plain = Command::new("/bin/true");
    deny_child_process_creation(&mut plain, EPERM);
    let status = plain.status().expect("plain executable should start");
    assert!(status.success(), "a command that does not fork should run");
}

#[test]
fn process_policy_pre_exec_callback_exits_before_guest_exec() {
    let mut command = Command::new("/bin/true");
    deny_child_process_creation(&mut command, EPERM);
    // The child exits normally after the policy callback so LLVM can flush that pre-exec path;
    // an exec would replace the instrumented image before its profile is written.
    unsafe {
        command.pre_exec(|| {
            std::process::exit(0);
        });
    }
    let status = command
        .status()
        .expect("the child should reach the post-policy callback");
    assert!(
        status.success(),
        "the child should exit successfully after installing its process policy"
    );
}

#[test]
fn threads_fall_back_from_clone3_and_remain_available() {
    let output = scenario_command("thread")
        .output()
        .expect("child should start");
    assert_scenario_ran("thread", &output);
}

#[test]
fn clone_arguments_and_clone3_have_the_configured_denials() {
    let output = scenario_command("clone_rules")
        .output()
        .expect("child should start");
    assert_scenario_ran("clone_rules", &output);
}

#[test]
fn namespace_creation_is_denied_while_processes_still_run() {
    let output = namespace_scenario_command("namespace_rules")
        .output()
        .expect("child should start");
    assert_scenario_ran("namespace_rules", &output);
}

#[test]
fn unfiltered_namespace_clone_fails_with_einval() {
    assert_eq!(
        raw_clone(CLONE_SIGHAND_FLAG | CLONE_NEWNET_FLAG),
        libc::EINVAL,
        "without a filter the kernel should reject this clone with EINVAL, so the EPERM in the scenario comes from the filter"
    );
}

#[test]
fn unknown_process_scenario_fails_instead_of_passing() {
    let output = scenario_command("unknown")
        .output()
        .expect("child should start");
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("unknown process scenario"),
        "unknown scenarios should fail; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn child_filter_installation_errors_reach_command_spawn() {
    let mut command = Command::new(env::current_exe().expect("test executable should be known"));
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(SCENARIO_ENV, "install_error");
    let output = command.output().expect("scenario process should start");
    assert_scenario_ran("install_error", &output);
}

#[test]
#[ignore = "re-executed under the process policy by scenario tests"]
fn child_entry() {
    let scenario = env::var(SCENARIO_ENV).expect("scenario should be set");
    match scenario.as_str() {
        "thread" => {
            let thread = std::thread::spawn(|| 42);
            assert_eq!(thread.join().expect("thread should join"), 42);
        }
        "clone_rules" => {
            assert_eq!(raw_clone(CLONE_SIGHAND_FLAG), libc::EPERM);
            assert_eq!(
                raw_clone(CLONE_THREAD_FLAG | CLONE_NEWNET_FLAG),
                libc::EPERM
            );
            assert_eq!(raw_clone(CLONE_THREAD_FLAG | CLONE_HIGH_FLAG), libc::EPERM);
            assert_eq!(raw_clone3(), ENOSYS_I32);
        }
        "namespace_rules" => {
            assert_eq!(
                raw_clone(CLONE_SIGHAND_FLAG | CLONE_NEWNET_FLAG),
                libc::EPERM,
                "a clone with CLONE_NEWNET should be denied with EPERM"
            );
            assert_eq!(
                raw_clone(CLONE_SIGHAND_FLAG | CLONE_NEWUSER_FLAG),
                libc::EPERM,
                "a clone with CLONE_NEWUSER should be denied with EPERM"
            );
            assert_eq!(
                raw_clone(CLONE_SIGHAND_FLAG | CLONE_HIGH_FLAG),
                libc::EPERM,
                "a clone with a flag above the low 32 bits should be denied with EPERM"
            );
            assert_eq!(
                raw_clone3(),
                ENOSYS_I32,
                "clone3 should be denied with ENOSYS so that glibc falls back to clone"
            );
            let status = Command::new("/bin/true")
                .status()
                .expect("a plain child process should start");
            assert!(
                status.success(),
                "a child process without namespace flags should still run"
            );
            let thread = std::thread::spawn(|| 42);
            assert_eq!(
                thread.join().expect("thread should join"),
                42,
                "a thread should still be created and joined"
            );
        }
        "install_error" => {
            deny_syscalls(&[Syscall::Prctl], ENOSYS).expect("prctl filter should install");
            let mut command = Command::new("/bin/true");
            deny_child_process_creation(&mut command, EPERM);
            let error = command
                .status()
                .expect_err("the child should report its filter installation error");
            assert_eq!(error.raw_os_error(), Some(ENOSYS_I32));
        }
        other => panic!("unknown process scenario `{other}`"),
    }
    println!("{DONE_PREFIX}{scenario}");
}

/// Invokes clone with invalid flags that the kernel rejects before creating a task. The filter
/// must reject each call before the kernel sees its arguments.
fn raw_clone(flags: libc::c_ulong) -> i32 {
    // SAFETY: The test uses either CLONE_SIGHAND without CLONE_VM or CLONE_THREAD without
    // CLONE_SIGHAND. Linux rejects both combinations before task creation, so no child can use
    // the null stack or return into this test.
    let result = unsafe {
        libc::syscall(
            libc::SYS_clone,
            flags,
            std::ptr::null::<libc::c_void>(),
            std::ptr::null_mut::<libc::pid_t>(),
            std::ptr::null_mut::<libc::pid_t>(),
            0_u64,
        )
    };
    assert_eq!(result, -1, "invalid clone flags must not create a task");
    io::Error::last_os_error()
        .raw_os_error()
        .expect("OS errno should exist")
}

/// Supplies a valid clone3 argument area with deliberately invalid thread flags; without seccomp
/// the kernel rejects it with EINVAL before creating a task.
fn raw_clone3() -> i32 {
    let mut arguments = [0_u64; 11];
    arguments[0] = CLONE_THREAD_FLAG;
    // SAFETY: The buffer is an 88-byte aligned clone_args area, and CLONE_THREAD without the
    // required VM and SIGHAND flags is rejected before task creation. The kernel reads, but does
    // not retain, the argument buffer.
    let result = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            std::ptr::from_mut(&mut arguments),
            std::mem::size_of_val(&arguments),
        )
    };
    assert_eq!(result, -1, "clone3 must not create a task");
    io::Error::last_os_error()
        .raw_os_error()
        .expect("OS errno should exist")
}
