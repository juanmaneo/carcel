#![cfg(target_os = "linux")]

use sandbox_run::{RunError, UNSHARE_PROGRAM, launch, launch_command};
use std::env;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;

#[test]
fn launch_command_unshares_every_namespace_before_the_guest_exec() {
    let enter_arguments = [OsString::from("enter"), OsString::from("--root")];
    let command = launch_command(Path::new("/usr/bin/carcel"), &enter_arguments);

    assert_eq!(command.get_program(), OsStr::new("setpriv"));
    let arguments: Vec<String> = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        arguments,
        [
            "--pdeathsig",
            "KILL",
            "--",
            UNSHARE_PROGRAM,
            "--kill-child",
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--uts",
            "--ipc",
            "--net",
            "--",
            "/usr/bin/carcel",
            "enter",
            "--root",
        ],
        "the guest must run under all six namespaces, with self_exe before its arguments, and setpriv must kill unshare when carcel dies"
    );
}

#[test]
fn launch_command_without_guest_arguments_ends_at_self_exe() {
    let command = launch_command(Path::new("/usr/bin/carcel"), &[]);

    let last = command
        .get_args()
        .last()
        .expect("the command should have arguments");
    assert_eq!(last, OsStr::new("/usr/bin/carcel"));
}

/// `launch` looks up `setpriv` on the PATH of the process that calls it, which only a child
/// process can change without `set_var`. The child runs the ignored `launch_child` test.
#[test]
fn launch_without_setpriv_on_path_is_a_launch_error() {
    let output = Command::new(env::current_exe().expect("the test binary path should be known"))
        .args(["--exact", "launch_child", "--ignored", "--nocapture"])
        .env("PATH", "/nonexistent")
        .output()
        .expect("the test binary should start");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("launch-error-ok"),
        "launch must return RunError::Launch when setpriv cannot be found; stdout: {stdout}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "re-executed with an empty PATH by launch_without_setpriv_on_path_is_a_launch_error"]
fn launch_child() {
    let outcome = launch(Path::new("/usr/bin/carcel"), &[]);
    assert!(
        matches!(outcome, Err(RunError::Launch { .. })),
        "launch should fail with RunError::Launch, got {outcome:?}"
    );
    println!("launch-error-ok");
}
