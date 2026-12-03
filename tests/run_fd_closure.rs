#![cfg(target_os = "linux")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const SYSTEM_BINDS: [(&str, &str); 4] = [
    ("/usr", "/usr"),
    ("/bin", "/bin"),
    ("/lib", "/lib"),
    ("/lib64", "/lib64"),
];
const SENTINEL: &str = "inherited-descriptor-must-not-reach-guest";

fn descriptor_fixture() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock should be after the epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "carcel-inherited-fd-{}-{nanos}",
        std::process::id()
    ));
    fs::write(&path, format!("{SENTINEL}\n")).expect("test should create the descriptor fixture");
    path
}

fn run_with_inherited_descriptor(path: &Path) -> Output {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "exec 9<\"$1\"; shift; exec \"$@\"", "carcel-fd-test"])
        .arg(path)
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .args(["run"]);
    for (source, target) in SYSTEM_BINDS {
        command.args(["--ro-bind", source, target]);
    }
    command
        .args([
            "--",
            "/bin/sh",
            "-c",
            "printf 'guest-started\n'; IFS= read -r value <&9 || exit 42; printf '%s' \"$value\"",
        ])
        .output()
        .expect("the public carcel CLI should start")
}

fn namespace_was_denied(output: &Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("unshare: unshare failed")
}

#[test]
fn guest_cannot_read_an_inherited_file_descriptor() {
    let descriptor_path = descriptor_fixture();
    let output = run_with_inherited_descriptor(&descriptor_path);
    fs::remove_file(&descriptor_path).expect("test should remove its descriptor fixture");

    assert!(
        !namespace_was_denied(&output),
        "unprivileged user namespaces are required to run this test; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.code() == Some(42),
        "the guest's read from the inherited descriptor should fail: {output:?}"
    );
    assert!(
        output.stdout == b"guest-started\n",
        "the guest should start without receiving descriptor contents: {output:?}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(SENTINEL),
        "the inherited descriptor contents must not be exposed to the guest"
    );
}
