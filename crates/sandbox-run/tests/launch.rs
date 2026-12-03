#![cfg(target_os = "linux")]

use sandbox_run::{UNSHARE_PROGRAM, launch_command};
use std::ffi::{OsStr, OsString};
use std::path::Path;

#[test]
fn launch_command_unshares_every_namespace_before_the_guest_exec() {
    let enter_arguments = [OsString::from("enter"), OsString::from("--root")];
    let command = launch_command(Path::new("/usr/bin/carcel"), &enter_arguments);

    assert_eq!(command.get_program(), OsStr::new(UNSHARE_PROGRAM));
    let arguments: Vec<String> = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        arguments,
        [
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
        "the guest must run under all six namespaces, with self_exe before its arguments"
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
