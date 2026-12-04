#![cfg(target_os = "linux")]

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

const GUEST_STARTED: &[u8] = b"guest-started\n";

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

/// Prefixes `script` with a marker that is printed only once the guest shell has started, so a
/// probe that fails cannot be mistaken for a guest that never ran.
fn after_start(script: &str) -> String {
    format!("printf 'guest-started\\n'; {script}")
}

/// Reads `path` with the shell's `read` builtin. Guests may not fork, so an external command such
/// as `cat` fails under a shell that forks for it (dash), and the test would pass for the wrong
/// reason.
fn read_with_builtin(path: &str) -> String {
    format!("IFS= read -r line < {path} && printf '%s\\n' \"$line\"")
}

/// Runs `carcel run` with the bind directives, the system directories, and `script` under
/// `/bin/sh`.
fn run_sh(root: &Path, script: &str) -> Output {
    run_program_with_env(root, "/bin/sh", &["-c", script], None)
}

fn run_sh_with_env(root: &Path, script: &str, host_env: (&str, &str)) -> Output {
    run_program_with_env(root, "/bin/sh", &["-c", script], Some(host_env))
}

fn run_program_with_env(
    root: &Path,
    guest: &str,
    arguments: &[&str],
    host_env: Option<(&str, &str)>,
) -> Output {
    run_program(root, guest, arguments, host_env, None)
}

fn run_program_with_open_file_limit(
    root: &Path,
    guest: &str,
    arguments: &[&str],
    limit: u64,
) -> Output {
    run_program(root, guest, arguments, None, Some(limit))
}

fn run_program(
    root: &Path,
    guest: &str,
    arguments: &[&str],
    host_env: Option<(&str, &str)>,
    max_open_files: Option<u64>,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_carcel"));
    if let Some((name, value)) = host_env {
        command.env(name, value);
    }
    command.arg("run");
    if let Some(limit) = max_open_files {
        command.arg("--max-open-files").arg(limit.to_string());
    }
    command.arg("--ro-bind").arg(root.join("data")).arg("/data");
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
    command
        .output()
        .expect("test should be able to start the carcel binary")
}

/// Fails the test when the host denies unprivileged user namespaces. In that case the guest
/// never runs, so the assertions would pass for the wrong reason.
fn require_namespaces(output: &Output) {
    assert!(
        !is_namespace_denied(output),
        "unprivileged user namespaces are required to run these tests; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `unshare(1)` prints this prefix when the kernel refuses the namespace request, before the
/// guest is ever started.
fn is_namespace_denied(output: &Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("unshare: unshare failed")
}

#[test]
fn guest_reads_a_read_only_bind() {
    let root = fixture();
    let output = run_sh(&root, &after_start(&read_with_builtin("/data/message")));
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "the guest should read the bound file; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, b"guest-started\nhello from the sandbox\n",
        "the guest should run and read the exact bound file contents"
    );
}

#[test]
fn guest_cannot_see_host_paths_outside_the_binds() {
    let root = fixture();
    let host_path = root.join("secret/token");
    let output = run_sh(
        &root,
        &after_start(&read_with_builtin(&host_path.display().to_string())),
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        !output.status.success(),
        "the guest should not read a host path that was not bound"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("No such file"),
        "the unbound path should be missing in the guest view; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, GUEST_STARTED,
        "the guest should run and receive no bytes from the unbound host path"
    );
}

#[test]
fn guest_cannot_traverse_above_the_new_root() {
    let root = fixture();
    let host_path = root.join("secret/token");
    let script = format!(
        "/../../{}",
        host_path.display().to_string().trim_start_matches('/')
    );
    let output = run_sh(&root, &after_start(&read_with_builtin(&script)));
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        !output.status.success(),
        "traversal with `..` should not reach the host tree"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("No such file"),
        "traversal should resolve inside the new root and miss the host file; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, GUEST_STARTED,
        "the guest should run and receive no bytes through `..`"
    );
}

#[test]
fn guest_cannot_write_through_a_read_only_bind() {
    let root = fixture();
    let output = run_sh(&root, &after_start("echo changed > /data/message"));
    let contents = fs::read(root.join("data/message"));
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        !output.status.success(),
        "a write through a read-only bind should fail"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Read-only file system"),
        "the write should be refused by the read-only bind; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, GUEST_STARTED,
        "the guest should run before the write is refused"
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
fn guest_policy_denies_namespace_and_mount_calls() {
    let root = fixture();
    // Prove namespace setup succeeded separately: an inner unshare denial has similar stderr to
    // an outer launcher namespace failure.
    let baseline = run_program_with_env(&root, "/bin/true", &[], None);
    require_namespaces(&baseline);
    assert!(baseline.status.success(), "a baseline guest should start");
    // Each syscall probe is the guest image so checking the process policy does not itself require
    // the shell to create a child process, which the same policy forbids.
    let unshare = run_program_with_env(&root, "/usr/bin/unshare", &["--user", "true"], None);
    // `/data` exists in the new root, so a mount denial comes from seccomp rather than a missing
    // mount point.
    let mount = run_program_with_env(
        &root,
        "/usr/bin/mount",
        &["-t", "tmpfs", "tmpfs", "/data"],
        None,
    );
    remove_fixture(&root);
    assert!(
        !unshare.status.success(),
        "the guest must be denied unshare by the seccomp policy"
    );
    assert!(
        String::from_utf8_lossy(&unshare.stderr).contains("Operation not permitted"),
        "unshare must fail with the seccomp denial; stderr: {}",
        String::from_utf8_lossy(&unshare.stderr)
    );
    assert!(
        !mount.status.success(),
        "the guest must be denied mount by the seccomp policy"
    );
    assert!(
        String::from_utf8_lossy(&mount.stderr).contains("permission denied"),
        "mount must fail with the seccomp denial; stderr: {}",
        String::from_utf8_lossy(&mount.stderr)
    );
}

#[test]
fn missing_guest_executable_is_reported() {
    let root = fixture();
    let output = run_program_with_env(&root, "/missing/carcel-guest", &[], None);
    remove_fixture(&root);
    require_namespaces(&output);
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
fn guest_inherits_the_configured_open_file_limit() {
    let root = fixture();
    let output = run_program_with_open_file_limit(
        &root,
        "/bin/sh",
        &["-c", "printf 'guest-started\\n'; ulimit -n"],
        64,
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "the guest should start with the configured descriptor limit: {output:?}"
    );
    assert_eq!(
        output.stdout, b"guest-started\n64\n",
        "the guest should observe the configured soft open-file limit"
    );
}

#[test]
fn guest_starts_with_clean_environment_and_fixed_path() {
    let root = fixture();
    let output = run_sh_with_env(
        &root,
        &after_start("test -z \"${CARCEL_HOST_MARKER+x}\" && test \"$PATH\" = /usr/bin:/bin"),
        ("CARCEL_HOST_MARKER", "host-only-value"),
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "the guest should not inherit host environment variables and should receive the fixed PATH; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, GUEST_STARTED, "the guest should run");
}

#[test]
fn guest_exit_status_is_returned() {
    let root = fixture();
    let output = run_sh(&root, &after_start("exit 7"));
    remove_fixture(&root);
    require_namespaces(&output);
    assert_eq!(
        output.status.code(),
        Some(7),
        "carcel run should return the guest's exit status"
    );
    assert_eq!(output.stdout, GUEST_STARTED, "the guest should run");
}

#[test]
fn signaled_guest_returns_shell_status() {
    let root = fixture();
    let output = run_sh(&root, &after_start("kill -KILL $$"));
    remove_fixture(&root);
    require_namespaces(&output);
    assert_eq!(
        output.status.code(),
        Some(137),
        "SIGKILL should map to 137: {output:?}"
    );
    assert_eq!(output.stdout, GUEST_STARTED, "the guest should run");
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
fn unresolvable_executable_path_is_reported_before_namespaces() {
    let root = fixture();
    // An empty /proc hides /proc/self/exe, so the launcher cannot find its own executable and
    // fails before it creates any namespace for the guest.
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "--", "sh", "-c"])
        .arg("mount -t tmpfs tmpfs /proc && exec \"$0\" run -- /bin/true")
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .env("TMPDIR", &root)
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
            && String::from_utf8_lossy(&output.stderr).contains("no /proc/self/exe available"),
        "an unresolvable launcher path should fail before namespaces: {output:?}"
    );
    assert_eq!(
        staging_count, 0,
        "a failed launch should leave no staging root"
    );
}

#[test]
fn enter_outside_a_fresh_mount_namespace_is_refused() {
    let root = fixture();
    // Without `--mount` the mount tree is the caller's, so making it private is refused before
    // anything changes. This runs the entry step only, and the host root is never touched.
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--"])
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .args(["__enter"])
        .arg(&root)
        .args(["--", "/bin/true"])
        .output()
        .expect("the launcher should start");
    remove_fixture(&root);
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("make the mount tree private"),
        "namespace entry outside a fresh mount tree should be refused: {output:?}"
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
    let cases: &[&[&str]] = &[
        &["run", "--bind", "/tmp"],
        &["run", "--max-open-files"],
        &["run", "--max-open-files", "zero", "--", "/bin/true"],
        &["run", "--max-open-files", "0", "--", "/bin/true"],
        &[
            "run",
            "--max-open-files",
            "64",
            "--max-open-files",
            "128",
            "--",
            "/bin/true",
        ],
    ];
    for arguments in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
            .args(*arguments)
            .output()
            .expect("test should be able to start the carcel binary");
        assert!(
            !output.status.success(),
            "malformed arguments should fail: {arguments:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("usage: carcel run"),
            "malformed arguments should print usage: {arguments:?}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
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

#[test]
fn malformed_launcher_commands_report_usage_before_namespace_creation() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let invalid_target = OsStr::from_bytes(b"/\xff");
    let invalid_limit = OsStr::from_bytes(b"\xff");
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
        &[
            OsStr::new("run"),
            OsStr::new("--max-open-files"),
            invalid_limit,
            OsStr::new("--"),
            OsStr::new("/bin/true"),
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
