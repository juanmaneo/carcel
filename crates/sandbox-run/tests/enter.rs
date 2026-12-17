#![cfg(target_os = "linux")]

//! `enter_namespace` changes the calling process's root, so each scenario re-runs this test
//! binary under `unshare` and the ignored `child_entry` test performs the call. The child prints
//! `scenario-ok:<name>` only after its checks pass, so a scenario that never ran cannot pass.

use rustix::fs::{StatVfsMountFlags, statvfs};
use rustix::mount::{MountFlags, mount};
use sandbox_hal::{Syscall, deny_syscalls};
use sandbox_run::{
    Plan, PlanBuilder, RunError, UNSHARE_PROGRAM, enter, enter_namespace, launch_command,
};
use std::env::{self, VarError};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::num::{NonZeroU16, NonZeroU64};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static FIXTURE_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Private, uniquely named fixture directory, removed on drop.
struct Fixture(PathBuf);

impl Fixture {
    /// `create_dir` fails on any existing entry (including a planted symlink), so the
    /// directory is guaranteed fresh; mode 0700 keeps other users out. The directory is not under
    /// `CARGO_TARGET_TMPDIR`: under coverage that lies inside the profile directory, which the nested
    /// scenarios bind, and a plain bind of a directory that holds a locked child mount fails with EINVAL.
    fn new(scenario: &str) -> io::Result<Self> {
        loop {
            let serial = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                env::temp_dir().join(format!("enter-{scenario}-{}-{serial}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Best-effort cleanup: a leftover directory under target/ must not mask the test result.
        drop(fs::remove_dir_all(&self.0));
    }
}

const SCENARIO_ENV: &str = "CARCEL_ENTER_SCENARIO";
const BASE_ENV: &str = "CARCEL_ENTER_BASE";
const CHILD_TEST: &str = "child_entry";
const DONE_PREFIX: &str = "scenario-ok:";
/// `EPERM` on Linux. It is the errno the guest policy uses, so denied calls read as "Operation
/// not permitted".
const EPERM: NonZeroU16 = NonZeroU16::MIN;
/// Signal numbers on Linux x86_64 and aarch64.
const SIGKILL: i32 = 9;
const SIGXCPU: i32 = 24;
const RESOURCE_LIMITS_SCRIPT: &str =
    "ulimit -t; ulimit -v; ulimit -f; ulimit -H -t; ulimit -H -v; ulimit -H -f";
const GUEST_THREAD_ENV: &str = "CARCEL_ENTER_GUEST_THREAD";
const GUEST_THREAD_MARKER: &str = "guest-thread-ok";
/// Printed by a nested guest shell, which exists only if the outer shell could fork.
const NESTED_SHELL_MARKER: &str = "nested-shell-ran";
const NESTED_SHELL_SCRIPT: &str = "sh -c 'echo nested-shell-ran'; true";
/// Writes `allowed` if `TIOCSTI` (0x5412) succeeds on stdin, otherwise `denied:` and the errno
/// text. Under the guest policy the call fails with EPERM before the kernel runs it. Without the
/// policy, a stdin that is not a terminal fails with ENOTTY, so the expected text tells them apart.
/// The argument is a variable because perl's `ioctl` writes through it, and a literal is read-only.
const TIOCSTI_SCRIPT: &str = r#"my $arg = "x"; open(my $fh, '>', '/rw/ioctl') or die "open: $!"; if (defined ioctl(STDIN, 0x5412, $arg)) { print $fh "allowed" } else { print $fh "denied: $!" } close($fh) or die "close: $!";"#;
/// Each guest makes one system call that the guest policy denies and records the errno text in
/// `/rw/result`. The arguments are dummy values: a denied call fails with EPERM before the kernel
/// checks them, while an allowed call fails with another errno, so the expected text tells them
/// apart.
const PIDFD_OPEN_SCRIPT: &str = r#"import os
result = "allowed"
try:
    os.pidfd_open(0)
except OSError as error:
    result = error.strerror
with open("/rw/result", "w") as file:
    file.write(result)
"#;
const PIDFD_GETFD_SCRIPT: &str = r#"import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
result = "allowed"
if libc.syscall(438, -1, 0, 0) == -1:
    result = os.strerror(ctypes.get_errno())
with open("/rw/result", "w") as file:
    file.write(result)
"#;
/// The kcmp number is architecture specific, so the script selects it from the machine name.
const KCMP_SCRIPT: &str = r#"import ctypes, os, platform
number = {"x86_64": 312, "aarch64": 272}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)
result = "allowed"
if libc.syscall(number, 0, 0, 0, 0, 0) == -1:
    result = os.strerror(ctypes.get_errno())
with open("/rw/result", "w") as file:
    file.write(result)
"#;
/// Creates empty files in `/scratch` until one fails, then records the count and the errno name.
/// The loop stops at 4096, so a tmpfs without an inode limit reports that bound instead of filling
/// memory.
const CREATE_FILES_SCRIPT: &str = r#"import errno, os
created = 0
failure = "none"
while created < 4096:
    try:
        os.close(os.open("/scratch/file-%d" % created, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except OSError as error:
        failure = errno.errorcode[error.errno]
        break
    created += 1
with open("/rw/result", "w") as file:
    file.write("%d %s" % (created, failure))
"#;

/// Allocates 16 MiB, then 1 GiB, and records which allocations succeeded. Under a 256 MiB
/// address-space limit the first fits and the second fails.
const ALLOCATE_SCRIPT: &str = r#"results = []
for size in (16 << 20, 1 << 30):
    try:
        bytearray(size)
        results.append("ok")
    except MemoryError:
        results.append("MemoryError")
with open("/rw/result", "w") as file:
    file.write(" ".join(results))
"#;
/// Writes 2 MiB to `/rw/big` and records the errno name of the failed write and the size the file
/// reached. Python ignores `SIGXFSZ`, so a write past `RLIMIT_FSIZE` fails with `EFBIG` instead of
/// killing the guest.
const WRITE_BIG_FILE_SCRIPT: &str = r#"import errno, os
failure = "none"
try:
    with open("/rw/big", "wb") as file:
        file.write(b"x" * (2 << 20))
except OSError as error:
    failure = errno.errorcode[error.errno]
with open("/rw/result", "w") as file:
    file.write("%s %d" % (failure, os.path.getsize("/rw/big")))
"#;

/// Failures of the child entry point. Each one means the scenario did not run as the parent
/// expects, so the child exits non-zero and the parent test fails.
#[derive(Debug, thiserror::Error)]
enum ChildError {
    #[error("`CARCEL_ENTER_SCENARIO` is not set; `child_entry` only runs under a scenario test")]
    MissingScenario(#[source] VarError),
    #[error("`CARCEL_ENTER_BASE` is not set; the scenario needs its fixture directory")]
    MissingBase(#[source] VarError),
    #[error("unknown scenario `{0}`")]
    UnknownScenario(String),
    #[error("nested scenario `{scenario}` did not run to the end; stderr: {stderr}")]
    NestedScenario {
        scenario: &'static str,
        stderr: String,
    },
    #[error("the scenario could not set up its fixture")]
    Setup(#[from] io::Error),
    #[error("the scenario could not mount its fixture")]
    Mount(#[from] rustix::io::Errno),
    #[error("the scenario could not build its plan")]
    Plan(#[from] RunError),
    #[error("the scenario could not run the enter step")]
    Enter(#[source] RunError),
    #[error("expected `{expected}`, but enter_namespace returned {outcome}")]
    Unexpected {
        expected: &'static str,
        outcome: String,
    },
}

fn current_exe() -> PathBuf {
    env::current_exe().expect("the test binary path should be known")
}

fn child_arguments() -> Vec<OsString> {
    ["--exact", CHILD_TEST, "--ignored", "--nocapture"]
        .into_iter()
        .map(OsString::from)
        .collect()
}

/// Creates the fixture tree that every scenario reads from or binds.
fn prepare_fixture(scenario: &str) -> Fixture {
    let fixture =
        Fixture::new(scenario).expect("the scenario should get a fresh fixture directory");
    let base = fixture.path();
    for dir in ["ro", "rw", "root", "outside"] {
        fs::create_dir_all(base.join(dir)).expect("fixture directories should be created");
    }
    fs::write(base.join("ro/file"), "hello").expect("the read-only fixture should be written");
    fs::write(base.join("regular-file"), "").expect("the regular file should be written");
    fixture
}

/// Runs `command` for `scenario`, with the fixture base in the environment.
fn scenario_output(mut command: Command, scenario: &str, base: &Path) -> Output {
    command
        .env(SCENARIO_ENV, scenario)
        .env(BASE_ENV, base)
        .output()
        .expect("the scenario child should start")
}

fn assert_scenario_ran(scenario: &str, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("{DONE_PREFIX}{scenario}")),
        "scenario `{scenario}` should run its checks to the end and print `{DONE_PREFIX}{scenario}`; stdout: {stdout}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Runs `scenario` inside fresh namespaces built by `launch_command` and returns its fixture.
fn run_scenario(scenario: &str) -> Fixture {
    let fixture = prepare_fixture(scenario);
    let command = launch_command(&current_exe(), &child_arguments());
    let output = scenario_output(command, scenario, fixture.path());
    assert_scenario_ran(scenario, &output);
    fixture
}

fn run_scenario_with_ignored_sigchld(scenario: &str) -> Fixture {
    let fixture = prepare_fixture(scenario);
    let mut arguments = vec![OsString::from("--ignore-signal=CHLD"), current_exe().into()];
    arguments.extend(child_arguments());
    let command = launch_command(Path::new("/usr/bin/env"), &arguments);
    let output = scenario_output(command, scenario, fixture.path());
    assert_scenario_ran(scenario, &output);
    fixture
}

/// Plan with one writable bind of `source` at `/data`.
fn data_plan(source: &Path) -> Result<Plan, ChildError> {
    let mut builder = PlanBuilder::new();
    builder.bind(source, "/data")?;
    add_profile_directory(&mut builder)?;
    Ok(builder.build()?)
}

/// Binds the coverage profile directory at its own path. LLVM writes its profile at exit, which
/// can be after the host root is detached, so the directory must stay reachable.
fn add_profile_directory(builder: &mut PlanBuilder) -> Result<(), ChildError> {
    if let Some(profile) = env::var_os("LLVM_PROFILE_FILE") {
        let profile_path = std::path::absolute(profile)?;
        let profile_dir = profile_path
            .parent()
            .expect("profile should have a directory");
        let target = profile_dir
            .to_str()
            .expect("profile directory should be UTF-8");
        builder.bind(profile_dir, target)?;
    }
    Ok(())
}

/// Requires `enter_namespace` to fail at the step named `expected`.
fn child_expect_failure(
    plan: &Plan,
    new_root: &Path,
    expected: &'static str,
) -> Result<(), ChildError> {
    match enter_namespace(plan, new_root) {
        Err(RunError::Syscall { context, .. }) if context == expected => Ok(()),
        other => Err(ChildError::Unexpected {
            expected,
            outcome: format!("{other:?}"),
        }),
    }
}

/// Requires `enter` to fail at the step named `expected`, before the guest starts.
fn child_expect_enter_failure(
    plan: &Plan,
    new_root: &Path,
    guest: Command,
    expected: &'static str,
) -> Result<(), ChildError> {
    match enter(plan, new_root, guest) {
        Err(RunError::Syscall { context, .. }) if context == expected => Ok(()),
        other => Err(ChildError::Unexpected {
            expected,
            outcome: format!("{other:?}"),
        }),
    }
}

/// Denies `syscall` in this process, then requires `enter` to fail at the step `expected`.
fn child_deny_then_enter(
    base: &Path,
    syscall: Syscall,
    expected: &'static str,
) -> Result<(), ChildError> {
    deny_syscalls(&[syscall], EPERM)?;
    child_expect_enter_failure(
        &data_plan(&base.join("ro"))?,
        &base.join("root"),
        Command::new("/bin/true"),
        expected,
    )
}

fn child_missing_guest(base: &Path) -> Result<(), ChildError> {
    let plan = data_plan(&base.join("ro"))?;
    match enter(&plan, &base.join("root"), Command::new("/no-such-guest")) {
        Err(RunError::GuestStart { source }) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        other => Err(ChildError::Unexpected {
            expected: "a guest that cannot be found",
            outcome: format!("{other:?}"),
        }),
    }
}

/// Creates a root containing the system binaries used by direct guest commands.
fn system_plan(
    base: &Path,
    max_open_files: Option<NonZeroU64>,
    max_processes: Option<NonZeroU64>,
) -> Result<Plan, ChildError> {
    let mut builder = system_builder(base)?;
    if let Some(limit) = max_open_files {
        builder.max_open_files(limit);
    }
    if let Some(processes) = max_processes {
        builder.max_processes(processes);
    }
    Ok(builder.build()?)
}

/// The system binaries and the writable `/rw` bind that direct guest commands share.
fn system_builder(base: &Path) -> Result<PlanBuilder, ChildError> {
    let mut builder = PlanBuilder::new();
    for system_dir in ["/usr", "/bin", "/lib", "/lib64"] {
        builder.read_only_bind(system_dir, system_dir)?;
    }
    builder.bind(base.join("rw"), "/rw")?;
    add_profile_directory(&mut builder)?;
    Ok(builder)
}

fn child_guest_tool(
    base: &Path,
    program: &str,
    arguments: &[&str],
    expected_code: i32,
) -> Result<(), ChildError> {
    let mut guest = Command::new(program);
    guest.args(arguments);
    let status = enter(&system_plan(base, None, None)?, &base.join("root"), guest)
        .map_err(ChildError::Enter)?;
    assert_eq!(
        status.code(),
        Some(expected_code),
        "guest command should be denied with its expected status"
    );
    Ok(())
}

fn child_guest_fork_denied(base: &Path) -> Result<(), ChildError> {
    let mut guest = Command::new("/bin/sh");
    guest.args(["-c", NESTED_SHELL_SCRIPT]);
    let status = enter(&system_plan(base, None, None)?, &base.join("root"), guest)
        .map_err(ChildError::Enter)?;
    assert!(
        !status.success(),
        "guest shell must fail when fork is denied"
    );
    Ok(())
}

fn child_guest_plain_command(base: &Path) -> Result<(), ChildError> {
    let status = enter(
        &system_plan(base, None, None)?,
        &base.join("root"),
        Command::new("/bin/true"),
    )
    .map_err(ChildError::Enter)?;
    assert!(status.success(), "plain guest command should run");
    Ok(())
}

fn child_guest_open_file_limit(base: &Path) -> Result<(), ChildError> {
    let plan = system_plan(
        base,
        Some(NonZeroU64::new(64).expect("64 is non-zero")),
        None,
    )?;
    let mut guest = Command::new("/bin/sh");
    guest.args(["-c", "ulimit -n > /rw/open-limit"]);
    let status = enter(&plan, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        status.success(),
        "guest should run with its configured descriptor limit"
    );
    Ok(())
}

/// Spins in a shell builtin loop under a one-second CPU limit. The kernel kills the guest with
/// SIGKILL, because its hard limit equals its soft limit; SIGXCPU is accepted too.
fn child_guest_cpu_limit(base: &Path) -> Result<(), ChildError> {
    let mut builder = system_builder(base)?;
    builder.max_cpu_seconds(NonZeroU64::MIN);
    let mut guest = Command::new("/bin/sh");
    guest.args(["-c", "while :; do :; done"]);
    let status = enter(&builder.build()?, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        matches!(status.signal(), Some(SIGKILL | SIGXCPU)),
        "a guest that spins past its CPU limit should be killed by SIGKILL or SIGXCPU; got {status:?}"
    );
    Ok(())
}

fn child_guest_python_with(
    base: &Path,
    configure: impl FnOnce(&mut PlanBuilder) -> &mut PlanBuilder,
    script: &str,
) -> Result<(), ChildError> {
    let mut builder = system_builder(base)?;
    configure(&mut builder);
    child_guest_python(&builder.build()?, base, script)
}

fn child_guest_thread(base: &Path) -> Result<(), ChildError> {
    let executable = current_exe();
    let executable_dir = executable
        .parent()
        .expect("test executable should have a parent directory");
    let executable_name = executable
        .file_name()
        .expect("test executable should have a file name");
    let mut builder = PlanBuilder::new();
    for system_dir in ["/usr", "/bin", "/lib", "/lib64"] {
        builder.read_only_bind(system_dir, system_dir)?;
    }
    builder.read_only_bind(executable_dir, "/test")?;
    add_profile_directory(&mut builder)?;
    let mut guest = Command::new(Path::new("/test").join(executable_name));
    guest
        .args(["--exact", "guest_thread_entry", "--ignored", "--nocapture"])
        .env_clear()
        .env(GUEST_THREAD_ENV, GUEST_THREAD_MARKER);
    let status = enter(&builder.build()?, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(status.success(), "guest thread program should run");
    Ok(())
}

fn child_tmpfs_limit(base: &Path) -> Result<(), ChildError> {
    let mut builder = PlanBuilder::new();
    builder.tmpfs(
        "/scratch",
        NonZeroU64::new(65536).expect("65536 is non-zero"),
    )?;
    add_profile_directory(&mut builder)?;
    enter_namespace(&builder.build()?, &base.join("root")).map_err(ChildError::Enter)?;

    fs::write("/scratch/small", "x")
        .expect("a small write within the tmpfs size limit should succeed");
    let error = fs::write("/scratch/big", vec![0_u8; 131_072])
        .expect_err("a write past the tmpfs size limit should fail");
    assert_eq!(
        error.raw_os_error(),
        Some(rustix::io::Errno::NOSPC.raw_os_error()),
        "a write past the tmpfs size limit should fail with ENOSPC"
    );
    Ok(())
}

fn child_tmpfs_under_file(base: &Path) -> Result<(), ChildError> {
    let new_root = base.join("tmpfs-blocked");
    fs::create_dir(&new_root)?;
    fs::write(new_root.join("scratch"), "")?;
    let mut builder = PlanBuilder::new();
    builder.tmpfs(
        "/scratch",
        NonZeroU64::new(65536).expect("65536 is non-zero"),
    )?;
    child_expect_failure(&builder.build()?, &new_root, "create a mount point")
}

fn child_guest_process_limit(base: &Path) -> Result<(), ChildError> {
    let plan = system_plan(
        base,
        None,
        Some(NonZeroU64::new(16).expect("16 is non-zero")),
    )?;
    let script = format!("ulimit -u > /rw/process-limit && sh -c 'echo {NESTED_SHELL_MARKER}'");
    // `ulimit -u` is a bash option, and `/bin/sh` is not guaranteed to be bash.
    let mut guest = Command::new("/bin/bash");
    guest.args(["-c", script.as_str()]);
    let status = enter(&plan, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        status.success(),
        "guest shell should record its process limit and fork a nested shell"
    );
    Ok(())
}

fn child_guest_tiocsti_denied(base: &Path) -> Result<(), ChildError> {
    // perl opens /dev/null at startup and the new root has no /dev, so this bind adds only that
    // node. It is writable, as the jail binds it, because `2>/dev/null` writes to it.
    let mut builder = system_builder(base)?;
    builder.bind("/dev/null", "/dev/null")?;
    let mut guest = Command::new("/usr/bin/perl");
    guest.args(["-e", TIOCSTI_SCRIPT]);
    let status = enter(&builder.build()?, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        status.success(),
        "guest perl should write its ioctl result and exit successfully"
    );
    Ok(())
}

/// Runs `script` as a python3 guest under `plan`. The script records its result in `/rw/result`.
fn child_guest_python(plan: &Plan, base: &Path, script: &str) -> Result<(), ChildError> {
    let mut guest = Command::new("/usr/bin/python3");
    guest.args(["-c", script]);
    let status = enter(plan, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        status.success(),
        "guest python should record its result and exit successfully"
    );
    Ok(())
}

/// The system binaries plus a tmpfs of `max_bytes` at `/scratch`.
fn scratch_plan(base: &Path, max_bytes: u64) -> Result<Plan, ChildError> {
    let mut builder = system_builder(base)?;
    builder.tmpfs(
        "/scratch",
        NonZeroU64::new(max_bytes).expect("the tmpfs size should be non-zero"),
    )?;
    Ok(builder.build()?)
}

fn child_loopback(base: &Path) -> Result<(), ChildError> {
    let mut builder = system_builder(base)?;
    builder.loopback();
    let mut guest = Command::new("/usr/bin/python3");
    guest.args([
        "-c",
        "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); c=socket.socket(); c.connect(s.getsockname()); a,_=s.accept(); c.sendall(b'x'); assert a.recv(1)==b'x'",
    ]);
    let status = enter(&builder.build()?, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        status.success(),
        "loopback should carry guest-local traffic"
    );
    Ok(())
}

fn shell_helper_plan(base: &Path, script: &str) -> Result<Plan, ChildError> {
    let mut builder = system_builder(base)?;
    builder.helper("/bin/sh", [OsString::from("-c"), OsString::from(script)])?;
    Ok(builder.build()?)
}

fn child_helper_ready(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf 'ready\\n'; cat >/rw/helper-input")?;
    let mut guest = Command::new("/bin/sh");
    guest.args(["-c", "printf guest-ran > /rw/helper-guest"]);
    let status = enter(&plan, &base.join("root"), guest).map_err(ChildError::Enter)?;
    assert!(
        status.success(),
        "the guest should start after helper readiness"
    );
    Ok(())
}

fn child_helper_start_failure(base: &Path) -> Result<(), ChildError> {
    let mut builder = system_builder(base)?;
    builder.helper("/no-such-helper", std::iter::empty())?;
    match enter(
        &builder.build()?,
        &base.join("root"),
        Command::new("/bin/true"),
    ) {
        Err(RunError::HelperStart { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(())
        }
        other => Err(ChildError::Unexpected {
            expected: "a helper that cannot be started",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_no_readiness(base: &Path) -> Result<(), ChildError> {
    let mut builder = system_builder(base)?;
    builder.helper("/bin/true", std::iter::empty())?;
    match enter(
        &builder.build()?,
        &base.join("root"),
        Command::new("/bin/true"),
    ) {
        Err(RunError::HelperNotReady { .. }) => Ok(()),
        other => Err(ChildError::Unexpected {
            expected: "a helper that closes stdout without its readiness line",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_wrong_readiness(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf 'not-ready\\n'; exec /bin/sleep 30")?;
    match enter(&plan, &base.join("root"), Command::new("/bin/true")) {
        Err(RunError::HelperNotReady { .. }) => Ok(()),
        other => Err(ChildError::Unexpected {
            expected: "a helper that writes the wrong readiness line",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_unterminated_readiness(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf ready")?;
    match enter(&plan, &base.join("root"), Command::new("/bin/true")) {
        Err(RunError::HelperNotReady { .. }) => Ok(()),
        other => Err(ChildError::Unexpected {
            expected: "a helper that prints the readiness word without its newline",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_overlong_readiness(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf '%065s\\n' ''; exec /bin/sleep 30")?;
    match enter(&plan, &base.join("root"), Command::new("/bin/true")) {
        Err(RunError::HelperNotReady { .. }) => Ok(()),
        other => Err(ChildError::Unexpected {
            expected: "a helper that exceeds the readiness-line limit",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_pipe_failure(base: &Path, max_open_files: u64) -> Result<(), ChildError> {
    let mut builder = system_builder(base)?;
    builder.max_open_files(
        NonZeroU64::new(max_open_files).expect("the descriptor limit should be non-zero"),
    );
    builder.helper(
        "/bin/sh",
        [OsString::from("-c"), OsString::from("printf 'ready\\n'")],
    )?;
    let result = enter(
        &builder.build()?,
        &base.join("root"),
        Command::new("/bin/true"),
    );
    match result {
        Err(RunError::HelperStart { source, .. })
            if source.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error()) =>
        {
            Ok(())
        }
        other => Err(ChildError::Unexpected {
            expected: "helper pipe creation to fail with EMFILE",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_failure(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf 'ready\\n'; cat >/rw/helper-input; exit 3")?;
    match enter(&plan, &base.join("root"), Command::new("/bin/true")) {
        Err(RunError::HelperFailed { status, .. }) if status.code() == Some(3) => Ok(()),
        other => Err(ChildError::Unexpected {
            expected: "a helper that exits with status 3",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_guest_and_helper_failure(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf 'ready\\n'; cat >/rw/helper-input; exit 3")?;
    match enter(&plan, &base.join("root"), Command::new("/no-such-guest")) {
        Err(RunError::GuestAndHelper { guest, helper })
            if matches!(*guest, RunError::GuestStart { .. })
                && matches!(*helper, RunError::HelperFailed { .. }) =>
        {
            Ok(())
        }
        other => Err(ChildError::Unexpected {
            expected: "a missing guest and a failing helper",
            outcome: format!("{other:?}"),
        }),
    }
}

fn child_helper_wait_failure(base: &Path) -> Result<(), ChildError> {
    let plan = shell_helper_plan(base, "printf 'ready\\n'; cat >/rw/helper-input")?;
    match enter(&plan, &base.join("root"), Command::new("/bin/true")) {
        Err(RunError::GuestAndHelper { guest, helper })
            if matches!(*guest, RunError::GuestStart { .. })
                && matches!(
                    *helper,
                    RunError::Syscall {
                        context: "wait for helper",
                        ..
                    }
                ) =>
        {
            Ok(())
        }
        other => Err(ChildError::Unexpected {
            expected: "the helper wait to fail when SIGCHLD is ignored",
            outcome: format!("{other:?}"),
        }),
    }
}

#[test]
fn enters_root_with_binds_and_detaches_host_root() {
    let fixture = run_scenario("success");
    assert_eq!(
        fs::read_to_string(fixture.path().join("rw/new")).expect("rw bind should reach the host"),
        "x",
        "a write through the rw bind must land in the host directory"
    );
    assert!(
        !fixture.path().join("ro/new").exists(),
        "a write through the ro bind must not land in the host directory"
    );
}

#[test]
fn missing_bind_source_is_a_syscall_error() {
    run_scenario("missing_source");
}

#[test]
fn mount_point_under_a_file_is_a_syscall_error() {
    run_scenario("target_under_file");
}

#[test]
fn old_root_under_a_file_is_a_syscall_error() {
    run_scenario("old_root_under_file");
}

#[test]
fn old_root_symlink_outside_the_root_fails_the_pivot() {
    run_scenario("old_root_symlink");
}

#[test]
fn populated_old_root_is_reported_when_it_cannot_be_removed() {
    run_scenario("old_root_not_empty");
}

#[test]
fn read_only_remount_keeps_the_locked_mount_flags() {
    run_scenario("read_only_locked_flags");
}

#[test]
fn tmpfs_is_size_limited() {
    run_scenario("tmpfs_limit");
}

#[test]
fn tmpfs_mount_point_under_a_file_is_a_syscall_error() {
    run_scenario("tmpfs_under_file");
}

#[test]
fn tmpfs_is_mounted_noexec_nosuid_and_nodev() {
    run_scenario("tmpfs_mount_flags");
}

#[test]
fn program_copied_into_a_tmpfs_cannot_run() {
    run_scenario("tmpfs_noexec");
}

#[test]
fn writable_bind_is_nosuid_and_nodev_but_allows_exec_by_default() {
    run_scenario("writable_bind_flags");
}

#[test]
fn program_copied_into_a_writable_bind_runs_by_default() {
    run_scenario("writable_bind_exec");
}

#[test]
fn writable_bind_of_a_device_node_stays_usable() {
    run_scenario("writable_device_bind");
}

#[test]
fn noexec_writable_stops_programs_in_a_writable_bind() {
    run_scenario("noexec_writable");
}

#[test]
fn writable_bind_of_a_locked_read_only_mount_stays_read_only() {
    run_scenario("writable_bind_of_locked_read_only_mount");
}

#[test]
fn mount_tree_outside_a_mount_namespace_is_not_made_private() {
    let fixture = prepare_fixture("outside_mount_namespace");
    let mut command = Command::new(UNSHARE_PROGRAM);
    command
        .args(["--user", "--map-root-user", "--"])
        .arg(current_exe())
        .args(child_arguments());
    let output = scenario_output(command, "outside_mount_namespace", fixture.path());
    assert_scenario_ran("outside_mount_namespace", &output);
}

#[test]
fn child_without_a_scenario_fails_with_a_typed_error() {
    let output = Command::new(current_exe())
        .args(child_arguments())
        .env_remove(SCENARIO_ENV)
        .output()
        .expect("the test binary should start");
    assert!(
        !output.status.success(),
        "the child entry point should not pass without a scenario"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("MissingScenario(NotPresent)"),
        "the child should fail with the typed missing-scenario error; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn denied_close_range_fails_the_descriptor_step() {
    run_scenario("deny_close_range");
}

#[test]
fn denied_prctl_fails_the_policy_step() {
    run_scenario("deny_prctl");
}

#[test]
fn denied_prlimit64_fails_the_resource_limit_step() {
    run_scenario("deny_prlimit64");
}

#[test]
fn denied_prlimit64_fails_the_process_limit_step() {
    run_scenario("deny_prlimit64_for_processes");
}

#[test]
fn missing_guest_is_a_guest_start_error() {
    run_scenario("missing_guest");
}

#[test]
fn guest_policy_denies_unshare() {
    run_scenario("guest_unshare_denied");
}

#[test]
fn guest_policy_denies_mount() {
    run_scenario("guest_mount_denied");
}

#[test]
fn guest_policy_denies_fork_with_eperm() {
    let fixture = prepare_fixture("guest_fork_denied");
    let output = scenario_output(
        launch_command(&current_exe(), &child_arguments()),
        "guest_fork_denied",
        fixture.path(),
    );
    assert_scenario_ran("guest_fork_denied", &output);
    // The guest's stdout flows into the scenario output, so the nested shell's marker would show
    // here if the fork had succeeded. The shell's message is not compared because shells word a
    // failed fork differently (dash: "Cannot fork").
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(NESTED_SHELL_MARKER),
        "the nested guest shell must not run; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn guest_policy_allows_a_plain_command() {
    run_scenario("guest_plain");
}

#[test]
fn guest_inherits_the_configured_open_file_limit() {
    let fixture = run_scenario("guest_open_file_limit");
    let observed = fs::read_to_string(fixture.path().join("rw/open-limit"))
        .expect("the guest should write its open-file limit through the writable bind");
    assert_eq!(
        observed.trim(),
        "64",
        "the guest should inherit the configured soft open-file limit"
    );
}

#[test]
fn helpers_keep_inherited_cpu_address_space_and_file_size_limits() {
    let inherited = Command::new("/bin/bash")
        .args(["-c", RESOURCE_LIMITS_SCRIPT])
        .output()
        .expect("bash should report the inherited resource limits");
    assert!(
        inherited.status.success(),
        "bash should read all inherited resource limits; got {inherited:?}"
    );
    let fixture = run_scenario("helper_resource_limits");
    let observed = fs::read(fixture.path().join("rw/helper-limits"))
        .expect("the helper should record its soft and hard resource limits");
    assert_eq!(
        observed, inherited.stdout,
        "helpers should retain inherited CPU, address-space, and file-size limits, not the guest caps"
    );
}

#[test]
fn guest_is_killed_at_its_cpu_time_limit() {
    run_scenario("guest_cpu_limit");
}

#[test]
fn guest_allocation_past_its_address_space_limit_fails() {
    let fixture = run_scenario("guest_address_space_limit");
    assert_eq!(
        guest_result(&fixture),
        "ok MemoryError",
        "under a 256 MiB address-space limit a 16 MiB allocation should succeed and a 1 GiB allocation should fail"
    );
}

#[test]
fn guest_write_past_its_file_size_limit_fails_with_efbig() {
    let fixture = run_scenario("guest_file_size_limit");
    assert_eq!(
        guest_result(&fixture),
        "EFBIG 1048576",
        "a write past the 1 MiB file-size limit should fail with EFBIG and leave the file at the limit"
    );
}

#[test]
fn denied_prlimit64_fails_the_guest_resource_limit_step() {
    run_scenario("deny_prlimit64_for_resources");
}

#[test]
fn guest_may_fork_within_its_process_limit() {
    let fixture = prepare_fixture("guest_process_limit");
    let output = scenario_output(
        launch_command(&current_exe(), &child_arguments()),
        "guest_process_limit",
        fixture.path(),
    );
    assert_scenario_ran("guest_process_limit", &output);
    let observed = fs::read_to_string(fixture.path().join("rw/process-limit"))
        .expect("the guest should write its process limit through the writable bind");
    assert_eq!(
        observed.trim(),
        "16",
        "the guest should inherit the configured process limit"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(NESTED_SHELL_MARKER),
        "the nested guest shell should run within the process limit; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn guest_cannot_inject_terminal_input_with_tiocsti() {
    let fixture = run_scenario("guest_tiocsti_denied");
    let observed = fs::read_to_string(fixture.path().join("rw/ioctl"))
        .expect("the guest should write its ioctl result through the writable bind");
    assert_eq!(
        observed.trim(),
        "denied: Operation not permitted",
        "the guest's TIOCSTI ioctl should fail with EPERM"
    );
}

#[test]
fn guest_policy_denies_pidfd_open() {
    let fixture = run_scenario("guest_pidfd_open_denied");
    assert_eq!(
        guest_result(&fixture),
        "Operation not permitted",
        "pidfd_open should fail with EPERM under the guest policy"
    );
}

#[test]
fn guest_policy_denies_pidfd_getfd() {
    let fixture = run_scenario("guest_pidfd_getfd_denied");
    assert_eq!(
        guest_result(&fixture),
        "Operation not permitted",
        "pidfd_getfd should fail with EPERM under the guest policy, so a guest cannot copy descriptors out of another process"
    );
}

#[test]
fn guest_policy_denies_kcmp() {
    let fixture = run_scenario("guest_kcmp_denied");
    assert_eq!(
        guest_result(&fixture),
        "Operation not permitted",
        "kcmp should fail with EPERM under the guest policy"
    );
}

#[test]
fn tmpfs_inode_limit_stops_empty_files_with_enospc() {
    let fixture = run_scenario("tmpfs_inode_limit");
    assert_eq!(
        guest_result(&fixture),
        "255 ENOSPC",
        "empty files use no bytes, so the inode limit should stop file creation with ENOSPC after 255 files: the 256-inode limit includes the root directory"
    );
}

#[test]
fn tmpfs_inode_limit_has_a_floor_for_small_sizes() {
    let fixture = run_scenario("tmpfs_inode_floor");
    assert_eq!(
        guest_result(&fixture),
        "15 ENOSPC",
        "a 1-byte tmpfs should still allow 15 empty files: the inode limit floors at 16, and the root directory uses one of them"
    );
}

/// Reads the result that a guest script recorded in `rw/result`.
fn guest_result(fixture: &Fixture) -> String {
    fs::read_to_string(fixture.path().join("rw/result"))
        .expect("the guest should record its result through the writable bind")
}

#[test]
fn loopback_is_enabled_only_when_requested() {
    run_scenario("loopback");
}

#[test]
fn ready_helper_starts_before_the_guest_and_stops_on_eof() {
    let fixture = run_scenario("helper_ready");
    assert_eq!(
        fs::read_to_string(fixture.path().join("rw/helper-guest"))
            .expect("the guest should run after the helper becomes ready"),
        "guest-ran",
        "the guest should run after helper readiness"
    );
}

#[test]
fn helper_start_failure_is_reported() {
    run_scenario("helper_start_failure");
}

#[test]
fn helper_without_readiness_line_is_reported() {
    run_scenario("helper_no_readiness");
}

#[test]
fn helper_with_wrong_readiness_line_is_stopped() {
    run_scenario("helper_wrong_readiness");
}

#[test]
fn helper_with_unterminated_readiness_line_is_reported() {
    run_scenario("helper_unterminated_readiness");
}

#[test]
fn helper_with_overlong_readiness_line_is_stopped() {
    run_scenario("helper_overlong_readiness");
}

#[test]
fn first_helper_pipe_creation_failure_is_reported() {
    run_scenario("helper_first_pipe_failure");
}

#[test]
fn second_helper_pipe_creation_failure_is_reported() {
    run_scenario("helper_second_pipe_failure");
}

#[test]
fn nonzero_helper_status_is_reported() {
    run_scenario("helper_failure");
}

#[test]
fn guest_start_and_helper_shutdown_errors_are_both_reported() {
    run_scenario("guest_and_helper_failure");
}

#[test]
fn helper_wait_failure_is_reported_when_sigchld_is_ignored() {
    run_scenario_with_ignored_sigchld("helper_wait_failure");
}

#[test]
fn guest_policy_allows_threads() {
    run_scenario("guest_thread");
}

#[test]
#[ignore = "re-executed by the scenario tests with CARCEL_ENTER_SCENARIO set"]
fn guest_thread_entry() {
    assert_eq!(
        env::var(GUEST_THREAD_ENV).expect("guest thread marker should be set"),
        GUEST_THREAD_MARKER
    );
    let thread = std::thread::spawn(|| 42);
    assert_eq!(thread.join().expect("guest thread should join"), 42);
}

#[test]
#[ignore = "re-executed by the scenario tests with CARCEL_ENTER_SCENARIO set"]
fn child_entry() -> Result<(), ChildError> {
    let scenario = env::var(SCENARIO_ENV).map_err(ChildError::MissingScenario)?;
    let base = PathBuf::from(env::var(BASE_ENV).map_err(ChildError::MissingBase)?);
    match scenario.as_str() {
        "success" => child_success(&base)?,
        "missing_source" => child_expect_failure(
            &data_plan(&base.join("missing"))?,
            &base.join("root"),
            "bind a host directory",
        )?,
        "target_under_file" => child_expect_failure(
            &data_plan(&base.join("ro"))?,
            &base.join("regular-file"),
            "create a mount point",
        )?,
        "old_root_under_file" => {
            let new_root = base.join("old-root-blocked");
            fs::create_dir_all(&new_root)?;
            fs::write(new_root.join(".carcel-old-root"), "")?;
            child_expect_failure(
                &data_plan(&base.join("ro"))?,
                &new_root,
                "create the old-root mount point",
            )?;
        }
        "old_root_symlink" => {
            let new_root = base.join("symlink-root");
            fs::create_dir_all(&new_root)?;
            symlink(base.join("outside"), new_root.join(".carcel-old-root"))?;
            child_expect_failure(
                &data_plan(&base.join("ro"))?,
                &new_root,
                "pivot into the new root",
            )?;
        }
        "old_root_not_empty" => {
            let new_root = base.join("populated-root");
            fs::create_dir_all(new_root.join(".carcel-old-root"))?;
            fs::write(new_root.join(".carcel-old-root/planted"), "")?;
            child_expect_failure(
                &data_plan(&base.join("ro"))?,
                &new_root,
                "remove the detached host root mount point",
            )?;
        }
        "read_only_locked_flags" => {
            let locked = base.join("locked");
            fs::create_dir(&locked)?;
            mount(
                "tmpfs",
                &locked,
                "tmpfs",
                MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NOATIME,
                c"",
            )?;
            // A nested user namespace locks these flags on the inherited tmpfs mount. The read-only
            // remount must repeat them, or the kernel refuses it with EPERM.
            nested_scenario("read_only_locked_flags_nested", &base)?;
        }
        "read_only_locked_flags_nested" => {
            let mut builder = PlanBuilder::new();
            builder.read_only_bind(base.join("locked"), "/data")?;
            add_profile_directory(&mut builder)?;
            enter_namespace(&builder.build()?, &base.join("root"))?;
            let error =
                fs::write("/data/new", "x").expect_err("a read-only bind must reject writes");
            assert_eq!(
                error.kind(),
                io::ErrorKind::ReadOnlyFilesystem,
                "the read-only bind of a locked-flag mount must fail with EROFS"
            );
        }
        "writable_bind_of_locked_read_only_mount" => {
            let locked = base.join("locked");
            fs::create_dir(&locked)?;
            mount("tmpfs", &locked, "tmpfs", MountFlags::RDONLY, c"")?;
            // A nested user namespace locks the read-only flag on the inherited tmpfs mount, so
            // the nosuid and nodev remount of the writable bind must keep it.
            nested_scenario("writable_bind_of_locked_read_only_mount_nested", &base)?;
        }
        "writable_bind_of_locked_read_only_mount_nested" => {
            let mut builder = PlanBuilder::new();
            builder.bind(base.join("locked"), "/data")?;
            add_profile_directory(&mut builder)?;
            enter_namespace(&builder.build()?, &base.join("root"))?;
            let error = fs::write("/data/new", "x")
                .expect_err("a writable bind of a locked read-only mount must stay read-only");
            assert_eq!(
                error.kind(),
                io::ErrorKind::ReadOnlyFilesystem,
                "a writable bind of a locked read-only mount should fail writes with EROFS"
            );
        }
        "tmpfs_limit" => child_tmpfs_limit(&base)?,
        "tmpfs_under_file" => child_tmpfs_under_file(&base)?,
        "tmpfs_mount_flags" => {
            enter_namespace(&scratch_plan(&base, 1 << 20)?, &base.join("root"))?;
            let flags = mount_flags("/scratch")?;
            assert!(
                flags.contains(
                    StatVfsMountFlags::NOEXEC
                        | StatVfsMountFlags::NOSUID
                        | StatVfsMountFlags::NODEV
                ),
                "a tmpfs should be mounted noexec, nosuid, and nodev, got {flags:?}"
            );
        }
        "tmpfs_noexec" => {
            let result = run_copied_true(&scratch_plan(&base, 1 << 20)?, &base, "/scratch/true")?;
            assert!(
                matches!(&result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied),
                "running a program copied into a tmpfs should fail with EACCES, got {result:?}"
            );
        }
        "writable_bind_flags" => {
            enter_namespace(&system_plan(&base, None, None)?, &base.join("root"))?;
            let flags = mount_flags("/rw")?;
            assert!(
                flags.contains(StatVfsMountFlags::NOSUID | StatVfsMountFlags::NODEV)
                    && !flags.contains(StatVfsMountFlags::NOEXEC),
                "a writable bind should be nosuid and nodev but not noexec by default, got {flags:?}"
            );
        }
        "writable_bind_exec" => {
            let result = run_copied_true(&system_plan(&base, None, None)?, &base, "/rw/true")?;
            assert!(
                matches!(&result, Ok(status) if status.success()),
                "a program copied into a writable bind should run by default, got {result:?}"
            );
        }
        "writable_device_bind" => {
            let mut builder = PlanBuilder::new();
            builder.bind("/dev/null", "/dev/null")?;
            add_profile_directory(&mut builder)?;
            enter_namespace(&builder.build()?, &base.join("root"))?;
            let written = fs::write("/dev/null", "discarded");
            assert!(
                written.is_ok(),
                "a writable bind of a device node should stay usable, got {written:?}"
            );
        }
        "noexec_writable" => {
            let mut builder = system_builder(&base)?;
            builder.noexec_writable();
            let result = run_copied_true(&builder.build()?, &base, "/rw/true")?;
            assert!(
                matches!(&result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied),
                "with noexec_writable, running a program copied into a writable bind should fail with EACCES, got {result:?}"
            );
        }
        "deny_close_range" => {
            child_deny_then_enter(&base, Syscall::CloseRange, "close inherited descriptors")?;
        }
        "deny_prctl" => {
            child_deny_then_enter(&base, Syscall::Prctl, "install the guest seccomp policy")?
        }
        "deny_prlimit64" => {
            deny_syscalls(&[Syscall::Prlimit64], EPERM)?;
            let mut builder = PlanBuilder::new();
            builder.bind(base.join("ro"), "/data")?;
            builder.max_open_files(NonZeroU64::new(64).expect("64 is non-zero"));
            add_profile_directory(&mut builder)?;
            child_expect_enter_failure(
                &builder.build()?,
                &base.join("root"),
                Command::new("/bin/true"),
                "set the guest open-file limit",
            )?;
        }
        "deny_prlimit64_for_processes" => {
            deny_syscalls(&[Syscall::Prlimit64], EPERM)?;
            let mut builder = PlanBuilder::new();
            builder.bind(base.join("ro"), "/data")?;
            builder.max_processes(NonZeroU64::new(16).expect("16 is non-zero"));
            add_profile_directory(&mut builder)?;
            child_expect_enter_failure(
                &builder.build()?,
                &base.join("root"),
                Command::new("/bin/true"),
                "set the guest process limit",
            )?;
        }
        "deny_prlimit64_for_resources" => {
            deny_syscalls(&[Syscall::Prlimit64], EPERM)?;
            let mut builder = PlanBuilder::new();
            builder.bind(base.join("ro"), "/data")?;
            builder.max_cpu_seconds(NonZeroU64::new(60).expect("60 is non-zero"));
            add_profile_directory(&mut builder)?;
            child_expect_enter_failure(
                &builder.build()?,
                &base.join("root"),
                Command::new("/bin/true"),
                "set a guest resource limit",
            )?;
        }
        "helper_resource_limits" => {
            let mut builder = system_builder(&base)?;
            builder
                .max_cpu_seconds(NonZeroU64::new(60).expect("60 is non-zero"))
                .max_address_space(NonZeroU64::new(256 << 20).expect("256 MiB is non-zero"))
                .max_file_size(NonZeroU64::new(1 << 20).expect("1 MiB is non-zero"));
            let script = format!(
                "{{ {RESOURCE_LIMITS_SCRIPT}; }} > /rw/helper-limits; printf 'ready\\n'; IFS= read -r line || true"
            );
            builder.helper("/bin/bash", [OsString::from("-c"), OsString::from(script)])?;
            let status = enter(
                &builder.build()?,
                &base.join("root"),
                Command::new("/bin/true"),
            )?;
            assert!(
                status.success(),
                "the guest should run after helper readiness"
            );
        }
        "guest_cpu_limit" => child_guest_cpu_limit(&base)?,
        "guest_address_space_limit" => child_guest_python_with(
            &base,
            |builder| {
                builder.max_address_space(NonZeroU64::new(256 << 20).expect("256 MiB is non-zero"))
            },
            ALLOCATE_SCRIPT,
        )?,
        "guest_file_size_limit" => child_guest_python_with(
            &base,
            |builder| builder.max_file_size(NonZeroU64::new(1 << 20).expect("1 MiB is non-zero")),
            WRITE_BIG_FILE_SCRIPT,
        )?,
        "missing_guest" => child_missing_guest(&base)?,
        "guest_unshare_denied" => {
            child_guest_tool(&base, "/usr/bin/unshare", &["--user", "true"], 1)?
        }
        "guest_mount_denied" => {
            child_guest_tool(
                &base,
                "/usr/bin/mount",
                &["-t", "tmpfs", "tmpfs", "/rw"],
                32,
            )?;
        }
        "guest_fork_denied" => child_guest_fork_denied(&base)?,
        "guest_plain" => child_guest_plain_command(&base)?,
        "guest_open_file_limit" => child_guest_open_file_limit(&base)?,
        "guest_thread" => child_guest_thread(&base)?,
        "guest_process_limit" => child_guest_process_limit(&base)?,
        "guest_tiocsti_denied" => child_guest_tiocsti_denied(&base)?,
        "guest_pidfd_open_denied" => {
            child_guest_python(&system_plan(&base, None, None)?, &base, PIDFD_OPEN_SCRIPT)?
        }
        "guest_pidfd_getfd_denied" => {
            child_guest_python(&system_plan(&base, None, None)?, &base, PIDFD_GETFD_SCRIPT)?
        }
        "guest_kcmp_denied" => {
            child_guest_python(&system_plan(&base, None, None)?, &base, KCMP_SCRIPT)?
        }
        "tmpfs_inode_limit" => {
            child_guest_python(&scratch_plan(&base, 1 << 20)?, &base, CREATE_FILES_SCRIPT)?
        }
        "tmpfs_inode_floor" => {
            child_guest_python(&scratch_plan(&base, 1)?, &base, CREATE_FILES_SCRIPT)?
        }
        "loopback" => child_loopback(&base)?,
        "helper_ready" => child_helper_ready(&base)?,
        "helper_start_failure" => child_helper_start_failure(&base)?,
        "helper_no_readiness" => child_helper_no_readiness(&base)?,
        "helper_wrong_readiness" => child_helper_wrong_readiness(&base)?,
        "helper_unterminated_readiness" => child_helper_unterminated_readiness(&base)?,
        "helper_overlong_readiness" => child_helper_overlong_readiness(&base)?,
        "helper_first_pipe_failure" => child_helper_pipe_failure(&base, 4)?,
        "helper_second_pipe_failure" => child_helper_pipe_failure(&base, 6)?,
        "helper_failure" => child_helper_failure(&base)?,
        "guest_and_helper_failure" => child_guest_and_helper_failure(&base)?,
        "helper_wait_failure" => child_helper_wait_failure(&base)?,
        "outside_mount_namespace" => child_expect_failure(
            &data_plan(&base.join("ro"))?,
            &base.join("root"),
            "make the mount tree private",
        )?,
        other => return Err(ChildError::UnknownScenario(other.to_owned())),
    }
    println!("{DONE_PREFIX}{scenario}");
    Ok(())
}

/// The mount flags of the filesystem holding `path`.
fn mount_flags(path: &str) -> Result<StatVfsMountFlags, ChildError> {
    Ok(statvfs(path)?.f_flag)
}

/// Enters `plan`, copies `true` to `path` inside the new root, and returns the result of running
/// the copy.
fn run_copied_true(
    plan: &Plan,
    base: &Path,
    path: &str,
) -> Result<io::Result<ExitStatus>, ChildError> {
    enter_namespace(plan, &base.join("root"))?;
    fs::copy("/usr/bin/true", path)?;
    Ok(Command::new(path).status())
}

/// Runs `scenario` in namespaces nested inside this process's, and requires it to pass.
fn nested_scenario(scenario: &'static str, base: &Path) -> Result<(), ChildError> {
    let output = launch_command(&current_exe(), &child_arguments())
        .env(SCENARIO_ENV, scenario)
        .env(BASE_ENV, base)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && stdout.contains(&format!("{DONE_PREFIX}{scenario}")) {
        Ok(())
    } else {
        Err(ChildError::NestedScenario {
            scenario,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

fn child_success(base: &Path) -> Result<(), ChildError> {
    let mut builder = PlanBuilder::new();
    builder.read_only_bind(base.join("ro"), "/ro")?;
    builder.bind(base.join("rw"), "/rw")?;
    builder.read_only_bind(base.join("ro/file"), "/one-file")?;
    add_profile_directory(&mut builder)?;
    enter_namespace(&builder.build()?, &base.join("root"))?;

    assert_eq!(
        fs::read_to_string("/ro/file")?,
        "hello",
        "ro bind is visible"
    );
    assert_eq!(
        fs::read_to_string("/one-file")?,
        "hello",
        "a read-only bind of a regular file should show its contents"
    );
    fs::write("/rw/new", "x")?;
    let ro_error = fs::write("/ro/new", "x").expect_err("a read-only bind must reject writes");
    assert_eq!(
        ro_error.kind(),
        io::ErrorKind::ReadOnlyFilesystem,
        "the ro bind must fail with EROFS"
    );
    let root_error =
        fs::write("/root-file", "x").expect_err("the new root itself must reject writes");
    assert_eq!(
        root_error.kind(),
        io::ErrorKind::ReadOnlyFilesystem,
        "the new root must be read-only, so writes to its / must fail with EROFS"
    );
    assert!(
        !Path::new("/.carcel-old-root").exists(),
        "the host root must be detached and removed"
    );
    assert_eq!(
        env::current_dir()?,
        Path::new("/"),
        "the process should be in the new root's /"
    );
    Ok(())
}
