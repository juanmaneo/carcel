#![cfg(target_os = "linux")]

use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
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
    run_command(root, guest, arguments, host_env, max_open_files)
        .output()
        .expect("test should be able to start the carcel binary")
}

/// The `carcel run` command for `guest` under `root`, which the caller starts.
fn run_command(
    root: &Path,
    guest: &str,
    arguments: &[&str],
    host_env: Option<(&str, &str)>,
    max_open_files: Option<u64>,
) -> Command {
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
}

/// Runs `carcel run` like `run_program`, with `options` placed before the `--` separator.
fn run_program_with_options(
    root: &Path,
    options: &[&str],
    host_env: (&str, &str),
    guest: &str,
    arguments: &[&str],
) -> Output {
    let (name, value) = host_env;
    let mut command = Command::new(env!("CARGO_BIN_EXE_carcel"));
    command.env(name, value).arg("run").args(options);
    command.arg("--ro-bind").arg(root.join("data")).arg("/data");
    // Keeps the coverage profile directory reachable, as explained in `run_program`.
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

/// Polls `temp` until `carcel run` creates its staging root. Returns `None` when the launcher exits
/// first, so a failed launch is reported by the caller instead of waiting forever. The launcher is
/// killed after ten seconds, so a hang fails the test.
fn wait_for_staging_root(child: &mut Child, temp: &Path) -> io::Result<Option<PathBuf>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        for listed in fs::read_dir(temp)? {
            let entry = listed?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("carcel-run-")
            {
                return Ok(Some(entry.path()));
            }
        }
        if child.try_wait()?.is_some() {
            return Ok(None);
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(5));
    }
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
fn guest_is_killed_at_its_cpu_time_limit() {
    let root = fixture();
    let output = run_program_with_options(
        &root,
        &["--max-cpu-seconds", "1"],
        ("CARCEL_UNUSED", "host-only"),
        "/bin/sh",
        &["-c", &after_start("while :; do :; done")],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert_eq!(output.stdout, GUEST_STARTED, "the guest should run");
    assert!(
        matches!(output.status.code(), Some(137 | 152)),
        "a guest that spins past its CPU limit should be killed by SIGKILL (137) or SIGXCPU (152): {output:?}"
    );
}

#[test]
fn unlimited_sentinel_is_rejected_before_namespaces() {
    for (option, resource) in [
        ("--max-cpu-seconds", "RLIMIT_CPU"),
        ("--max-address-space", "RLIMIT_AS"),
        ("--max-file-size", "RLIMIT_FSIZE"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
            .args(["run", option, &u64::MAX.to_string(), "--", "/bin/true"])
            .env("PATH", "")
            .output()
            .expect("the launcher should start");
        assert!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr)
                    .contains(&format!("{resource} must be finite")),
            "{option} must reject Linux's unlimited sentinel before looking for unshare; got {output:?}"
        );
    }
}

#[test]
fn guest_inherits_the_configured_cpu_address_space_and_file_size_limits() {
    let root = fixture();
    // bash reports `-v` and `-f` in KiB outside POSIX mode; `/bin/sh` is not guaranteed to be bash.
    let output = run_program_with_options(
        &root,
        &[
            "--max-cpu-seconds",
            "60",
            "--max-address-space",
            "268435456",
            "--max-file-size",
            "1048576",
        ],
        ("CARCEL_UNUSED", "host-only"),
        "/bin/bash",
        &[
            "-c",
            &after_start(
                "ulimit -t; ulimit -v; ulimit -f; ulimit -H -t; ulimit -H -v; ulimit -H -f",
            ),
        ],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "guest-started\n60\n262144\n1024\n60\n262144\n1024\n",
        "the guest should get equal soft and hard limits of 60 s CPU, 256 MiB address space, and 1 MiB file size; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Copies `true` into `directory` inside the guest, runs the copy, and prints its exit status.
fn run_copied_true(directory: &str) -> String {
    after_start(&format!(
        "cp /bin/true {directory}/true && {directory}/true; echo rc=$?"
    ))
}

/// Runs `run_copied_true` against `/work`, a writable bind of a fresh fixture directory, with
/// `extra` options added. The guest may fork, so it can run `cp`.
fn run_copied_true_in_writable_bind(extra: &[&str]) -> Output {
    let root = fixture();
    let work = root.join("work");
    fs::create_dir(&work).expect("test should create the writable bind source");
    let work_source = work.to_str().expect("the fixture path should be UTF-8");
    let mut options = vec!["--max-processes", "8", "--bind", work_source, "/work"];
    options.extend_from_slice(extra);
    let output = run_program_with_options(
        &root,
        &options,
        ("CARCEL_UNUSED", "host-only"),
        "/bin/sh",
        &["-c", &run_copied_true("/work")],
    );
    remove_fixture(&root);
    output
}

#[test]
fn program_copied_into_a_tmpfs_cannot_run() {
    let root = fixture();
    let output = run_program_with_options(
        &root,
        &["--max-processes", "8", "--tmpfs", "/scratch", "1048576"],
        ("CARCEL_UNUSED", "host-only"),
        "/bin/sh",
        &["-c", &run_copied_true("/scratch")],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        String::from_utf8_lossy(&output.stdout) == "guest-started\nrc=126\n"
            && String::from_utf8_lossy(&output.stderr).contains("Permission denied"),
        "a tmpfs is noexec, so running a program copied into it should fail with EACCES (status 126): {output:?}"
    );
}

#[test]
fn program_copied_into_a_writable_bind_runs_by_default() {
    let output = run_copied_true_in_writable_bind(&[]);
    require_namespaces(&output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "guest-started\nrc=0\n",
        "a writable bind allows exec by default, so the copied program should run; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn noexec_writable_stops_programs_in_a_writable_bind() {
    let output = run_copied_true_in_writable_bind(&["--noexec-writable"]);
    require_namespaces(&output);
    assert!(
        String::from_utf8_lossy(&output.stdout) == "guest-started\nrc=126\n"
            && String::from_utf8_lossy(&output.stderr).contains("Permission denied"),
        "with --noexec-writable, running a program copied into a writable bind should fail with EACCES (status 126): {output:?}"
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
fn explicit_environment_is_applied_and_path_remains_fixed() {
    let root = fixture();
    let script = after_start(
        "test \"$HTTP_PROXY\" = http://127.0.0.1:3128 && test \"$CARCEL_TEST_VALUE\" = 'first=second' && test \"$PATH\" = /usr/bin:/bin",
    );
    let output = run_program_with_options(
        &root,
        &[
            "--set-env",
            "HTTP_PROXY=http://127.0.0.1:3128",
            "--set-env",
            "CARCEL_TEST_VALUE=first=second",
        ],
        ("HTTP_PROXY", "host-value"),
        "/bin/sh",
        &["-c", &script],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "explicit values should reach the guest and PATH stay fixed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, GUEST_STARTED, "the guest should run");
}

#[test]
fn passed_variable_unset_on_the_host_is_absent_from_the_guest() {
    let root = fixture();
    let script = after_start("test -z \"${CARCEL_RUN_UNSET+x}\" && echo unset-omitted");
    let output = run_program_with_options(
        &root,
        &["--env", "CARCEL_RUN_UNSET"],
        ("CARCEL_RUN_OTHER", "host-value"),
        "/bin/sh",
        &["-c", &script],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "the guest should run when a passed name is unset on the host; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, b"guest-started\nunset-omitted\n",
        "a passed name that is unset on the host should be absent in the guest"
    );
}

#[test]
fn loopback_option_enables_guest_local_connections() {
    let root = fixture();
    let guest = "/usr/bin/python3";
    let script = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); c=socket.socket(); c.connect(s.getsockname()); a,_=s.accept(); c.sendall(b'x'); assert a.recv(1)==b'x'";
    let output = run_program_with_options(
        &root,
        &["--loopback"],
        ("CARCEL_UNUSED", "host-only"),
        guest,
        &["-c", script],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "loopback should allow guest-local connections; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn helper_readiness_gates_guest_and_helper_stops_at_eof() {
    let root = fixture();
    let output = run_program_with_options(
        &root,
        &[
            "--helper",
            "/bin/sh",
            "--helper-arg",
            "-c",
            "--helper-arg",
            "printf 'ready\\n'; IFS= read -r line || true",
        ],
        ("CARCEL_UNUSED", "host-only"),
        "/bin/sh",
        &["-c", &after_start(":")],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "the guest should start after its helper is ready and the helper should stop at EOF; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, GUEST_STARTED,
        "the guest should run after readiness"
    );
}

#[test]
fn helper_nonzero_exit_fails_the_run() {
    let root = fixture();
    let output = run_program_with_options(
        &root,
        &[
            "--helper",
            "/bin/sh",
            "--helper-arg",
            "-c",
            "--helper-arg",
            "printf 'ready\\n'; exit 3",
        ],
        ("CARCEL_UNUSED", "host-only"),
        "/bin/true",
        &[],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("exited with exit status: 3"),
        "a nonzero helper status should fail the run; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn relative_helper_program_is_rejected() {
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["run", "--helper", "relative/helper", "--", "/bin/true"])
        .output()
        .expect("test should be able to start the carcel binary");
    assert!(
        !output.status.success(),
        "a helper with a relative program path should be rejected: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("helper program `relative/helper` must be an absolute path"),
        "the error should name the rejected helper program; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
fn staging_root_is_owner_only_while_the_guest_runs_and_removed_after() {
    let root = fixture();
    let temp = root.join("tmp");
    fs::create_dir(&temp).expect("test should create a fresh TMPDIR");
    let mut child = run_command(&root, "/bin/sleep", &["2"], None, None)
        .env("TMPDIR", &temp)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("test should be able to start the carcel binary");
    let staging = wait_for_staging_root(&mut child, &temp)
        .expect("the TMPDIR should stay readable while carcel runs")
        .expect("carcel run should create its staging root while the guest runs");
    let mode = fs::metadata(&staging)
        .expect("the staging root should be readable while the guest runs")
        .mode()
        & 0o777;
    let output = child
        .wait_with_output()
        .expect("carcel run should finish after its guest");
    let leftover = staging.exists();
    remove_fixture(&root);
    require_namespaces(&output);
    assert_eq!(
        mode, 0o700,
        "the staging root should be created with mode 0700 while the guest runs"
    );
    assert!(
        !leftover,
        "the staging root should be removed after the run"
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

#[test]
fn malformed_tmpfs_cwd_env_and_process_arguments_are_usage_errors() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    // A case with a complete command line ends with `-- /bin/true`, so the option it names is
    // its only error. A case with a missing value omits `--`, which would be read as the value.
    let cases: &[&[&[u8]]] = &[
        &[b"run", b"--tmpfs"],
        &[b"run", b"--tmpfs", b"/scratch"],
        &[b"run", b"--tmpfs", b"/scratch", b"0", b"--", b"/bin/true"],
        &[b"run", b"--tmpfs", b"/scratch", b"big", b"--", b"/bin/true"],
        &[b"run", b"--tmpfs", b"/scratch", b"-1", b"--", b"/bin/true"],
        &[b"run", b"--tmpfs", b"/\xff", b"64", b"--", b"/bin/true"],
        &[
            b"run",
            b"--tmpfs",
            b"/scratch",
            b"\xff",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--max-processes"],
        &[b"run", b"--max-processes", b"0", b"--", b"/bin/true"],
        &[b"run", b"--max-processes", b"many", b"--", b"/bin/true"],
        &[b"run", b"--max-processes", b"\xff", b"--", b"/bin/true"],
        &[
            b"run",
            b"--max-processes",
            b"16",
            b"--max-processes",
            b"32",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--max-cpu-seconds"],
        &[b"run", b"--max-cpu-seconds", b"0", b"--", b"/bin/true"],
        &[b"run", b"--max-cpu-seconds", b"soon", b"--", b"/bin/true"],
        &[
            b"run",
            b"--max-cpu-seconds",
            b"1",
            b"--max-cpu-seconds",
            b"2",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--max-address-space"],
        &[b"run", b"--max-address-space", b"0", b"--", b"/bin/true"],
        &[b"run", b"--max-address-space", b"1G", b"--", b"/bin/true"],
        &[
            b"run",
            b"--max-address-space",
            b"4096",
            b"--max-address-space",
            b"8192",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--max-file-size"],
        &[b"run", b"--max-file-size", b"0", b"--", b"/bin/true"],
        &[b"run", b"--max-file-size", b"-1", b"--", b"/bin/true"],
        &[
            b"run",
            b"--max-file-size",
            b"4096",
            b"--max-file-size",
            b"8192",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--cwd"],
        &[b"run", b"--cwd", b"relative/dir", b"--", b"/bin/true"],
        &[
            b"run",
            b"--cwd",
            b"/a",
            b"--cwd",
            b"/b",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--env"],
        &[b"run", b"--env", b"PATH", b"--", b"/bin/true"],
        &[b"run", b"--env", b"A=B", b"--", b"/bin/true"],
        &[b"run", b"--env", b"", b"--", b"/bin/true"],
        &[b"run", b"--env", b"HTTP_PROXY", b"--", b"/bin/true"],
        &[b"run", b"--env", b"https_proxy", b"--", b"/bin/true"],
        &[b"run", b"--env", b"\xff", b"--", b"/bin/true"],
        &[b"run", b"--set-env"],
        &[b"run", b"--set-env", b"NO_EQUALS", b"--", b"/bin/true"],
        &[b"run", b"--set-env", b"=empty", b"--", b"/bin/true"],
        &[b"run", b"--set-env", b"PATH=/bad", b"--", b"/bin/true"],
        &[b"run", b"--set-env", b"\xff", b"--", b"/bin/true"],
        &[b"run", b"--loopback", b"--loopback", b"--", b"/bin/true"],
        &[
            b"run",
            b"--noexec-writable",
            b"--noexec-writable",
            b"--",
            b"/bin/true",
        ],
        &[b"run", b"--helper"],
        &[b"run", b"--helper-arg", b"arg", b"--", b"/bin/true"],
        &[b"run", b"--helper", b"/bin/sh", b"--helper-arg"],
        &[b"run", b"--ro-bind"],
        &[b"run", b"--ro-bind", b"/tmp"],
    ];
    for arguments in cases {
        let words: Vec<&OsStr> = arguments
            .iter()
            .map(|word| OsStr::from_bytes(word))
            .collect();
        let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
            .args(&words)
            .output()
            .expect("test should be able to start the carcel binary");
        assert!(
            !output.status.success(),
            "malformed arguments should fail: {words:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("usage: carcel run"),
            "malformed arguments should print usage: {words:?}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn invalid_tmpfs_target_is_rejected_before_namespaces() {
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(["run", "--tmpfs", "/..", "64", "--", "/bin/true"])
        .output()
        .expect("test should be able to start the carcel binary");
    assert!(
        !output.status.success(),
        "a tmpfs with a parent-traversal target should be rejected: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid mount target `/..`"),
        "the error should name the rejected tmpfs target; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tmpfs_mount_conflicting_with_a_bind_is_rejected_before_namespaces() {
    let root = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg("run")
        .arg("--bind")
        .arg(root.join("data"))
        .arg("/data")
        .args(["--tmpfs", "/data", "64", "--", "/bin/true"])
        .output()
        .expect("test should be able to start the carcel binary");
    remove_fixture(&root);
    assert!(
        !output.status.success(),
        "a tmpfs on the target of a bind should be rejected"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("conflicts with another mount"),
        "the error should report the tmpfs conflicting with the bind; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn guest_gets_tmpfs_working_directory_environment_and_process_limit() {
    let root = fixture();
    // `ulimit -u` is a bash builtin, and `/bin/sh` is not guaranteed to be bash.
    let script = after_start(
        "pwd; printf '%s\\n' \"$CARCEL_RUN_PASSED\"; ulimit -u; \
         echo scratch-data > /scratch/file && echo scratch-ok; /bin/true && echo child-ok",
    );
    let output = run_program_with_options(
        &root,
        &[
            "--tmpfs",
            "/scratch",
            "65536",
            "--cwd",
            "/data",
            "--env",
            "CARCEL_RUN_PASSED",
            "--max-processes",
            "16",
        ],
        ("CARCEL_RUN_PASSED", "passed-value"),
        "/bin/bash",
        &["-c", &script],
    );
    remove_fixture(&root);
    require_namespaces(&output);
    assert!(
        output.status.success(),
        "every step of the guest script should succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, b"guest-started\n/data\npassed-value\n16\nscratch-ok\nchild-ok\n",
        "the guest should start in /data with the passed variable, a 16-process limit, a writable tmpfs, and a working child process"
    );
}
