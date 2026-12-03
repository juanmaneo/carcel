use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

const SYSTEM_BINDS: [(&str, &str); 4] = [
    ("/usr", "/usr"),
    ("/bin", "/bin"),
    ("/lib", "/lib"),
    ("/lib64", "/lib64"),
];

fn fixture() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("test clock should be after the epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "carcel-run-test-{}-{timestamp}",
        std::process::id()
    ));
    fs::create_dir(&root).expect("test should create a fresh fixture root");
    fs::create_dir(root.join("data")).expect("test should create the bind source");
    fs::write(root.join("data/message"), b"hello from the sandbox\n")
        .expect("test should create the readable fixture");
    fs::create_dir(root.join("secret")).expect("test should create the host-only directory");
    fs::write(root.join("secret/token"), b"host secret\n")
        .expect("test should create the host-only fixture");
    root
}

fn remove_fixture(root: &Path) {
    fs::remove_dir_all(root).expect("test should remove its fixture root");
}

/// Runs `carcel run` with the bind directives, the system directories, and `script` under
/// `/bin/sh`. Returns `None` when the host denies unprivileged user namespaces, so that the
/// test skips instead of failing for an environment reason.
fn run_sh(root: &Path, script: &str) -> Option<Output> {
    run_program_with_env(root, "/bin/sh", &["-c", script], None)
}

fn run_sh_with_env(root: &Path, script: &str, host_env: Option<(&str, &str)>) -> Option<Output> {
    run_program_with_env(root, "/bin/sh", &["-c", script], host_env)
}

fn run_program_with_env(
    root: &Path,
    guest: &str,
    arguments: &[&str],
    host_env: Option<(&str, &str)>,
) -> Option<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_carcel"));
    if let Some((name, value)) = host_env {
        command.env(name, value);
    }
    command
        .arg("run")
        .arg("--ro-bind")
        .arg(root.join("data"))
        .arg("/data");
    // Under coverage the launcher process writes its profile at exit, after the host root is
    // detached, so the profile directory must stay reachable at the same path.
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE")
        && let Some(dir) = Path::new(&profile).parent()
    {
        command.arg("--bind").arg(dir).arg(dir);
    }
    for (source, target) in SYSTEM_BINDS {
        command.arg("--ro-bind").arg(source).arg(target);
    }
    command
        .arg("--")
        .arg(guest)
        .args(arguments)
        .stdin(Stdio::null());
    let output = command
        .output()
        .expect("test should be able to start the carcel binary");
    if is_namespace_denied(&output) {
        return None;
    }
    Some(output)
}

/// `unshare(1)` prints this prefix when the kernel refuses the namespace request, before the
/// guest is ever started. Only this exact failure is treated as an environment skip.
fn is_namespace_denied(output: &Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("unshare: unshare failed")
}

#[test]
fn guest_reads_a_read_only_bind() {
    let root = fixture();
    let output = run_sh(&root, "cat /data/message");
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert!(
        output.status.success(),
        "the guest should read the bound file; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, b"hello from the sandbox\n",
        "the guest should read the exact bound file contents"
    );
}

#[test]
fn guest_cannot_see_host_paths_outside_the_binds() {
    let root = fixture();
    let host_path = root.join("secret/token");
    let script = format!("cat {}", host_path.display());
    let output = run_sh(&root, &script);
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert!(
        !output.status.success(),
        "the guest should not read a host path that was not bound"
    );
    assert!(
        output.stdout.is_empty(),
        "the guest should not receive any bytes from the unbound host path"
    );
}

#[test]
fn guest_cannot_traverse_above_the_new_root() {
    let root = fixture();
    let host_path = root.join("secret/token");
    let script = format!(
        "cat /../../{}",
        host_path.display().to_string().trim_start_matches('/')
    );
    let output = run_sh(&root, &script);
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert!(
        output.stdout.is_empty(),
        "traversal with `..` should not reach the host tree"
    );
}

#[test]
fn guest_cannot_write_through_a_read_only_bind() {
    let root = fixture();
    let output = run_sh(&root, "echo changed > /data/message");
    let contents = fs::read(root.join("data/message"));
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert!(
        !output.status.success(),
        "a write through a read-only bind should fail"
    );
    assert_eq!(
        contents
            .expect("test should read the host fixture")
            .as_slice(),
        b"hello from the sandbox\n",
        "the host file should not change through a read-only bind"
    );
}

#[test]
fn missing_guest_executable_is_reported() {
    let root = fixture();
    let output = run_program_with_env(&root, "/missing/carcel-guest", &[], None);
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert!(
        !output.status.success(),
        "the launcher should fail when the guest executable does not exist"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("No such file or directory"),
        "the launcher should report the guest spawn error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn guest_starts_with_clean_environment_and_fixed_path() {
    let root = fixture();
    let output = run_sh_with_env(
        &root,
        "test -z \"${CARCEL_HOST_MARKER+x}\" && test \"$PATH\" = /usr/bin:/bin",
        Some(("CARCEL_HOST_MARKER", "host-only-value")),
    );
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert!(
        output.status.success(),
        "the guest should not inherit host environment variables and should receive the fixed PATH; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn guest_exit_status_is_returned() {
    let root = fixture();
    let output = run_sh(&root, "exit 7");
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert_eq!(
        output.status.code(),
        Some(7),
        "carcel run should return the guest's exit status"
    );
}

#[test]
fn signaled_guest_returns_shell_status() {
    let root = fixture();
    let output = run_sh(&root, "kill -KILL $$");
    remove_fixture(&root);
    let Some(output) = output else {
        eprintln!("skipped: unprivileged user namespaces are unavailable");
        return;
    };
    assert_eq!(
        output.status.code(),
        Some(137),
        "SIGKILL should map to 137: {output:?}"
    );
}

#[test]
fn staging_parent_that_is_a_file_is_reported() {
    let root = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["run", "--", "/bin/true"])
        .env("TMPDIR", root.join("data/message"))
        .env("PATH", &root)
        .output()
        .expect("the launcher should start");
    remove_fixture(&root);
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("Not a directory"),
        "a staging parent that is a file should fail with ENOTDIR: {output:?}"
    );
}

#[test]
fn missing_unshare_cleans_up_staging_root() {
    let root = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["run", "--", "/bin/true"])
        .env("TMPDIR", &root)
        .env("PATH", &root)
        .output()
        .expect("the launcher should start");
    let staging_count = fs::read_dir(&root)
        .expect("the staging parent should remain readable")
        .map(|entry| entry.expect("the directory entry should be readable"))
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("carcel-run-")
        })
        .count();
    remove_fixture(&root);
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("No such file or directory"),
        "a missing unshare should fail: {output:?}"
    );
    assert_eq!(
        staging_count, 0,
        "a failed launch should leave no staging root"
    );
}

#[test]
fn invalid_bind_targets_are_rejected() {
    for (entry, option) in [("run", "--bind"), ("__enter", "--ro-bind")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_carcel"));
        command.arg(entry);
        if entry == "__enter" {
            command.arg("/tmp");
        }
        let output = command
            .args([option, "/tmp", "/..", "--", "/bin/true"])
            .output()
            .expect("the launcher should start");
        assert!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("invalid mount target"),
            "{entry} should reject a parent-traversal {option} target: {output:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn namespace_entry_without_staging_root_is_rejected() {
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg("__enter")
        .output()
        .expect("the launcher should start");
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("usage: carcel run"),
        "namespace entry without a staging root should fail with usage: {output:?}"
    );
}

#[test]
fn malformed_run_arguments_are_usage_errors() {
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["run", "--bind", "/tmp"])
        .output()
        .expect("test should be able to start the carcel binary");
    assert!(
        !output.status.success(),
        "a bind without a target should fail"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("usage: carcel run"),
        "the error should print the run usage"
    );
}

#[test]
fn conflicting_bind_targets_are_rejected_before_namespaces() {
    let root = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg("run")
        .arg("--bind")
        .arg(root.join("data"))
        .arg("/data")
        .arg("--bind")
        .arg(root.join("secret"))
        .arg("/data/nested")
        .arg("--")
        .arg("/bin/true")
        .output()
        .expect("test should be able to start the carcel binary");
    remove_fixture(&root);
    assert!(
        !output.status.success(),
        "nested bind targets should be rejected"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("conflicts with another mount"),
        "the error should name the conflicting target"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn malformed_launcher_commands_report_usage_before_namespace_creation() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let invalid_target = OsStr::from_bytes(b"/\xff");
    let cases: &[&[&OsStr]] = &[
        &[OsStr::new("run")],
        &[OsStr::new("run"), OsStr::new("--unknown")],
        &[OsStr::new("run"), OsStr::new("--")],
        &[OsStr::new("run"), OsStr::new("--bind")],
        &[
            OsStr::new("run"),
            OsStr::new("--ro-bind"),
            OsStr::new("/tmp"),
            invalid_target,
        ],
        &[OsStr::new("__enter"), OsStr::new("/tmp")],
    ];
    for arguments in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
            .args(*arguments)
            .output()
            .expect("the launcher should start");
        assert!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("usage: carcel run"),
            "malformed invocation {arguments:?} should fail with usage: {output:?}"
        );
    }
}
