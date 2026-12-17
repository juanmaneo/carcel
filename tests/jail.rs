#![cfg(target_os = "linux")]

//! Tests for `carcel jail`, run through the real binary and namespace launcher. Each test gets its
//! own fixture directory under `std::env::temp_dir()`, which holds its project and policy file.
//!
//! Each guest prints a marker first, so a launch that fails before the guest runs cannot pass a
//! guest assertion.

use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::{fs::DirBuilderExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    thread,
    time::{Duration, Instant},
};

mod common;

use common::Profiles;

const GUEST_MARKER: &str = "guest-started";
const FORK_LOOP: &str = r#"print "guest-started\n"; my $forked = 0; while (1) { my $pid = fork(); if (!defined $pid) { print "forked=$forked fail=$!\n"; last; } if ($pid == 0) { sleep 5; exit 0; } $forked++; }"#;
const NETWORK_PROBE: &str = r#"print "guest-started\n"; use Socket; socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n"; connect($s, pack_sockaddr_in(9, inet_aton("127.0.0.1"))) or die "connect: $!\n"; print "connected\n";"#;
const NAMESPACE_PROBE: &str = r#"print "guest-started\n"; my $r = syscall(56, 0x800 | 0x40000000, 0, 0, 0, 0); print "clone-result=$r errno=$!\n";"#;
const TIOCSTI_PROBE: &str = r#"print "guest-started\n"; my $c = "x"; my $r = ioctl(STDIN, 0x5412, $c); print defined $r ? "allowed\n" : "denied: $!\n";"#;

static FIXTURE_COUNTER: AtomicU32 = AtomicU32::new(0);

/// A private directory holding one `project/` and the policy file of a single test. It is removed
/// on drop.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    /// `create` fails on an existing entry, so the directory is guaranteed fresh; mode 0700 keeps
    /// other users out. The directory is not under `CARGO_TARGET_TMPDIR`: under coverage that lies
    /// inside the profile directory, so a read-write grant of that directory would refuse the policy
    /// file as writable.
    fn new(name: &str) -> io::Result<Self> {
        loop {
            let serial = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = env::temp_dir().join(format!("jail-{name}-{}-{serial}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => {
                    let project = root.join("project");
                    fs::create_dir(&project)?;
                    fs::write(project.join("readme.txt"), "hello\n")?;
                    if let Some(profiles) = Profiles::for_fixture(&root) {
                        profiles.create()?;
                    }
                    return Ok(Self { root });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(profiles) = Profiles::for_fixture(&self.root) {
            profiles.finish();
        }
        // Best-effort cleanup: a leftover directory under target/ must not mask the test result.
        drop(fs::remove_dir_all(&self.root));
    }
}

/// Writes `body` as a policy file at `path`, the policy file of the fixture that holds it. Under
/// coverage the processes inside the namespace write their profiles at exit, after the host root is
/// detached, so the policy also mounts the fixture's profile staging directory over the profile
/// directory. The profile directory itself cannot be mounted writable, because it holds the carcel
/// binary and carcel refuses such a grant. `Fixture` collects the staged profiles when it drops.
fn write_policy(path: &Path, body: &str) {
    let profile_mount =
        profiles_of(Some(path)).map_or_else(String::new, |profiles| profiles.policy_mount());
    fs::write(path, format!("{body}{profile_mount}")).expect("the policy file should be written");
}

/// The profile staging of the fixture that holds `path`, which is the fixture root or anything
/// inside it. `None` outside coverage and for a path that no fixture holds.
fn profiles_of(path: Option<&Path>) -> Option<Profiles> {
    path?
        .ancestors()
        .filter_map(Profiles::for_fixture)
        .find(|profiles| profiles.working_directory().is_dir())
}

/// The directory that holds the carcel binary under test.
fn carcel_directory() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_carcel"))
        .parent()
        .expect("the carcel binary should be inside a directory")
}

/// Starts `command` in the profile staging directory of the fixture that holds `config`, so that
/// the host-side relay, which starts with an empty environment and so writes its profile to its
/// working directory, stages that profile too. Does nothing outside coverage or without a policy.
fn start_in_profile_staging(command: &mut Command, config: Option<&Path>) {
    if let Some(profiles) = profiles_of(config) {
        command.current_dir(profiles.working_directory());
    }
}

/// `carcel jail` for `project`, with `config` as `--config` when given. The caller appends the
/// guest command.
fn jail_command(project: &Path, config: Option<&Path>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_carcel"));
    command.arg("jail");
    if let Some(path) = config {
        command.arg("--config").arg(path);
    }
    command.arg(project).arg("--");
    start_in_profile_staging(&mut command, config);
    command
}

fn jail_command_with_open_file_limit(project: &Path, config: Option<&Path>, limit: u64) -> Command {
    let limit = limit.to_string();
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "ulimit -n \"$1\"; shift; exec \"$@\"",
        "sh",
        limit.as_str(),
    ]);
    command.arg(env!("CARGO_BIN_EXE_carcel")).arg("jail");
    if let Some(path) = config {
        command.arg("--config").arg(path);
    }
    command.arg(project).arg("--");
    start_in_profile_staging(&mut command, config);
    command
}

fn wait_for_relay_socket(child: &mut Child, temp_dir: &Path) -> io::Result<Option<PathBuf>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(None);
        }
        for entry in fs::read_dir(temp_dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("carcel-egress-")
            {
                let socket = entry.path().join("relay.sock");
                if socket.exists() {
                    return Ok(Some(socket));
                }
            }
        }
        if Instant::now() >= deadline {
            match child.kill() {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
                Err(error) => return Err(error),
            }
            child.wait()?;
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn request_denied_destination(socket: &Path) -> io::Result<Vec<u8>> {
    let mut connection = UnixStream::connect(socket)?;
    connection.write_all(
        b"CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example:443\r\n\r\n",
    )?;
    let mut response = Vec::new();
    connection.read_to_end(&mut response)?;
    Ok(response)
}

fn remove_relay_directory_before_socket(child: &mut Child, temp_dir: &Path) -> io::Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(false);
        }
        for entry in fs::read_dir(temp_dir)? {
            let entry = entry?;
            let directory = entry.path();
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("carcel-egress-")
                && !directory.join("relay.sock").exists()
            {
                thread::sleep(Duration::from_millis(5));
                match fs::remove_dir(&directory) {
                    Ok(()) => return Ok(true),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
                        ) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if Instant::now() >= deadline {
            match child.kill() {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
                Err(error) => return Err(error),
            }
            child.wait()?;
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn wait_for_fifo_open(child: &mut Child, fifo: &Path) -> io::Result<bool> {
    let fd_directory = PathBuf::from(format!("/proc/{}/fd", child.id()));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(false);
        }
        match fs::read_dir(&fd_directory) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    match fs::read_link(entry.path()) {
                        Ok(target) if target == fifo => return Ok(true),
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            match child.kill() {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
                Err(error) => return Err(error),
            }
            child.wait()?;
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Runs `attempt` until it stops failing with `ETXTBSY`. A test thread that forks while a file is
/// open for writing passes the descriptor to that child until its `exec`, so the first `exec` of a
/// freshly copied binary can find the file busy.
fn retry_while_busy<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match attempt() {
            Err(error)
                if error.kind() == io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

fn guest_output(project: &Path, config: Option<&Path>, guest: &[&str]) -> Output {
    let output = jail_command(project, config)
        .args(guest)
        .output()
        .expect("the carcel binary should start");
    if config.is_some() && output.status.success() {
        assert!(
            !stderr_of(&output).contains("LLVM Profile Error"),
            "a successful policy-backed jail should write its coverage profiles; stderr: {}",
            stderr_of(&output)
        );
    }
    output
}

fn shell_output(project: &Path, config: Option<&Path>, script: &str) -> Output {
    guest_output(project, config, &["/bin/sh", "-c", script])
}

/// Prefixes `script` with the guest marker, so a launch that fails before the guest runs is visible.
fn started(script: &str) -> String {
    format!("printf '{GUEST_MARKER}\\n'; {script}")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Fails the test when the guest never printed its marker. A launch that fails before the guest
/// runs would otherwise make the guest assertions pass for the wrong reason.
fn require_guest_started(output: &Output) {
    assert!(
        stdout_of(output).contains(GUEST_MARKER),
        "the guest should start before its checks run; stderr: {}",
        stderr_of(output)
    );
}

#[test]
fn project_is_read_only_by_default() {
    let fixture = Fixture::new("read-only-default").expect("the fixture should be created");
    let output = shell_output(
        &fixture.project(),
        None,
        &started("echo changed > /project/new"),
    );
    require_guest_started(&output);
    assert!(
        !output.status.success() && stderr_of(&output).contains("Read-only file system"),
        "a write to the project should fail with EROFS by default; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        !fixture.project().join("new").exists(),
        "the host project must not change through the guest"
    );
}

#[test]
fn project_is_writable_when_the_policy_grants_read_write() {
    let fixture = Fixture::new("read-write-policy").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[project]\naccess = \"read-write\"\n");
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &started("echo written > /project/new"),
    );
    require_guest_started(&output);
    assert!(
        output.status.success(),
        "a read-write project should accept writes; stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        fs::read_to_string(fixture.project().join("new")).expect("the new file should exist"),
        "written\n",
        "the guest's write should reach the host project"
    );
}

#[test]
fn guest_starts_in_the_project_directory() {
    let fixture = Fixture::new("cwd").expect("the fixture should be created");
    let output = shell_output(&fixture.project(), None, &started("pwd"));
    assert_eq!(
        stdout_of(&output),
        "guest-started\n/project\n",
        "the guest should start in /project; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn project_path_may_be_relative() {
    let fixture = Fixture::new("relative-project").expect("the fixture should be created");
    let script = started("cat readme.txt");
    let mut command = jail_command(Path::new("project"), None);
    command
        .current_dir(&fixture.root)
        .args(["/bin/sh", "-c", script.as_str()]);
    let output = command.output().expect("the carcel binary should start");
    assert_eq!(
        stdout_of(&output),
        "guest-started\nhello\n",
        "a relative project path should resolve against the working directory; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn environment_is_empty_except_for_the_fixed_path() {
    let fixture = Fixture::new("env-empty").expect("the fixture should be created");
    let script = started(
        r#"test -z "${CARCEL_JAIL_HOST_ONLY+x}" && test -z "${HOME+x}" && test "$PATH" = /usr/bin:/bin && echo env-clean"#,
    );
    let mut command = jail_command(&fixture.project(), None);
    command
        .env("CARCEL_JAIL_HOST_ONLY", "host-value")
        .args(["/bin/sh", "-c", script.as_str()]);
    let output = command.output().expect("the carcel binary should start");
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("env-clean"),
        "the guest should not inherit host variables and should get only the fixed PATH; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn passed_environment_variable_reaches_the_guest() {
    let fixture = Fixture::new("env-pass").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[env]\npass = [\"CARCEL_JAIL_PASSED\"]\n");
    let script = started("printf '%s\\n' \"$CARCEL_JAIL_PASSED\"");
    let mut command = jail_command(&fixture.project(), Some(&config));
    command
        .env("CARCEL_JAIL_PASSED", "passed-value")
        .args(["/bin/sh", "-c", script.as_str()]);
    let output = command.output().expect("the carcel binary should start");
    assert_eq!(
        stdout_of(&output),
        "guest-started\npassed-value\n",
        "a variable named in env.pass should reach the guest; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn unset_passed_variable_is_omitted_from_the_guest() {
    let fixture = Fixture::new("env-unset").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[env]\npass = [\"CARCEL_JAIL_UNSET\"]\n");
    let script = started("test -z \"${CARCEL_JAIL_UNSET+x}\" && echo unset-omitted");
    let mut command = jail_command(&fixture.project(), Some(&config));
    command
        .env_remove("CARCEL_JAIL_UNSET")
        .args(["/bin/sh", "-c", script.as_str()]);
    let output = command.output().expect("the carcel binary should start");
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("unset-omitted"),
        "an env.pass name that is unset on the host should be absent in the guest; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn path_cannot_be_passed_to_the_guest() {
    let fixture = Fixture::new("env-path").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[env]\npass = [\"PATH\"]\n");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("`env.pass` entry `PATH` cannot be passed to the guest"),
        "PATH in env.pass should be refused because the guest's PATH is fixed; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn malformed_passed_variable_names_are_refused() {
    let fixture = Fixture::new("env-malformed").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    for name in ["", "A=B"] {
        write_policy(&config, &format!("[env]\npass = [\"{name}\"]\n"));
        let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
        assert!(
            !output.status.success()
                && stderr_of(&output).contains("cannot be passed to the guest"),
            "the env.pass name `{name}` should be refused; stderr: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn read_only_extra_mount_is_visible_but_not_writable() {
    let fixture = Fixture::new("mount-ro").expect("the fixture should be created");
    let extra = fixture.file("extra");
    fs::create_dir(&extra).expect("the extra directory should be created");
    fs::write(extra.join("data.txt"), "extra\n").expect("the extra file should be written");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        &format!(
            "[[mount]]\nsource = '{}'\ntarget = \"/extra\"\n",
            extra.display()
        ),
    );
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &started("cat /extra/data.txt; echo changed > /extra/data.txt"),
    );
    require_guest_started(&output);
    assert_eq!(
        stdout_of(&output),
        "guest-started\nextra\n",
        "the read-only mount should be readable; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        stderr_of(&output).contains("Read-only file system"),
        "a write through a read-only mount should fail; stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        fs::read_to_string(extra.join("data.txt")).expect("the extra file should still exist"),
        "extra\n",
        "the host file must not change through a read-only mount"
    );
}

#[test]
fn read_write_extra_mount_is_writable() {
    let fixture = Fixture::new("mount-rw").expect("the fixture should be created");
    let extra = fixture.file("extra");
    fs::create_dir(&extra).expect("the extra directory should be created");
    fs::write(extra.join("data.txt"), "extra\n").expect("the extra file should be written");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        &format!(
            "[[mount]]\nsource = '{}'\ntarget = \"/extra\"\naccess = \"read-write\"\n",
            extra.display()
        ),
    );
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &started("echo changed > /extra/data.txt"),
    );
    require_guest_started(&output);
    assert!(
        output.status.success(),
        "a read-write mount should accept writes; stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        fs::read_to_string(extra.join("data.txt")).expect("the extra file should exist"),
        "changed\n",
        "the guest's write should reach the host through a read-write mount"
    );
}

#[test]
fn relative_mount_source_is_refused() {
    let fixture = Fixture::new("mount-relative").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        "[[mount]]\nsource = 'relative/dir'\ntarget = \"/x\"\n",
    );
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("mount source `relative/dir` must be an absolute path"),
        "a relative mount source should be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn missing_mount_source_is_refused() {
    let fixture = Fixture::new("mount-missing").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        &format!(
            "[[mount]]\nsource = '{}'\ntarget = \"/x\"\n",
            fixture.file("missing").display()
        ),
    );
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not resolve")
            && stderr_of(&output).contains("No such file or directory"),
        "a mount source that does not exist should be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn tmp_is_writable_within_its_configured_size() {
    let fixture = Fixture::new("tmp-limit").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[limits]\ntmp_bytes = 65536\n");
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &started(
            "echo small > /tmp/small && echo small-ok; head -c 1048576 /dev/zero > /tmp/big; echo big-rc=$?",
        ),
    );
    require_guest_started(&output);
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("small-ok") && stdout.contains("big-rc=1"),
        "a small write should fit and a write past tmp_bytes should fail; stdout: {stdout}"
    );
    assert!(
        stderr_of(&output).contains("No space left on device"),
        "the write past tmp_bytes should fail with ENOSPC; stderr: {}",
        stderr_of(&output)
    );
}

/// Copies `true` into `directory`, runs the copy, and prints its exit status.
fn run_copied_true(directory: &str) -> String {
    started(&format!(
        "cp /bin/true {directory}/true && {directory}/true; echo rc=$?"
    ))
}

#[test]
fn program_copied_into_tmp_cannot_run() {
    let fixture = Fixture::new("tmp-noexec").expect("the fixture should be created");
    let output = shell_output(&fixture.project(), None, &run_copied_true("/tmp"));
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("rc=126") && stderr_of(&output).contains("Permission denied"),
        "/tmp is noexec, so running a program copied into it should fail with EACCES (status 126); stdout: {}; stderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
}

#[test]
fn program_copied_into_a_read_write_project_runs_by_default() {
    let fixture = Fixture::new("project-exec").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[project]\naccess = \"read-write\"\n");
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &run_copied_true("/project"),
    );
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("rc=0"),
        "a read-write project allows exec by default, so the copied program should run; stdout: {}; stderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
}

#[test]
fn noexec_writable_policy_stops_programs_in_the_project() {
    let fixture = Fixture::new("project-noexec").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        "[project]\naccess = \"read-write\"\n\n[filesystem]\nnoexec_writable = true\n",
    );
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &run_copied_true("/project"),
    );
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("rc=126") && stderr_of(&output).contains("Permission denied"),
        "with filesystem.noexec_writable, running a program copied into the project should fail with EACCES (status 126); stdout: {}; stderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
    assert!(
        fixture.project().join("true").exists(),
        "the project should stay writable under filesystem.noexec_writable"
    );
}

#[test]
fn tmp_defaults_to_64_mib() {
    let fixture = Fixture::new("tmp-default").expect("the fixture should be created");
    let output = shell_output(
        &fixture.project(),
        None,
        &started(
            "head -c 67108864 /dev/zero > /tmp/fits && echo fits-ok; rm /tmp/fits; head -c 67108865 /dev/zero > /tmp/over; echo over-rc=$?",
        ),
    );
    require_guest_started(&output);
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("fits-ok") && stdout.contains("over-rc=1"),
        "/tmp should hold exactly 64 MiB by default; stdout: {stdout}; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn device_nodes_are_usable() {
    let fixture = Fixture::new("devices").expect("the fixture should be created");
    let output = shell_output(
        &fixture.project(),
        None,
        &started(
            "echo x > /dev/null && test -c /dev/zero && test -c /dev/random && test -c /dev/urandom && echo devices-ok",
        ),
    );
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("devices-ok"),
        "the guest should write /dev/null and see the zero, random, and urandom devices; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn network_is_unreachable() {
    let fixture = Fixture::new("network").expect("the fixture should be created");
    let output = guest_output(
        &fixture.project(),
        None,
        &["/usr/bin/perl", "-e", NETWORK_PROBE],
    );
    require_guest_started(&output);
    assert!(
        !output.status.success() && stderr_of(&output).contains("connect: Network is unreachable"),
        "the guest should have no network interface, so a loopback connect must fail; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn child_processes_run_within_the_process_limit() {
    let fixture = Fixture::new("child").expect("the fixture should be created");
    let output = shell_output(
        &fixture.project(),
        None,
        &started("/bin/true && echo child-ok"),
    );
    assert_eq!(
        stdout_of(&output),
        "guest-started\nchild-ok\n",
        "a child process should run under the default process limit; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn process_limit_stops_the_fork_loop() {
    let fixture = Fixture::new("fork-limit").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[limits]\nmax_processes = 16\n");
    let output = guest_output(
        &fixture.project(),
        Some(&config),
        &["/usr/bin/perl", "-e", FORK_LOOP],
    );
    require_guest_started(&output);
    let stdout = stdout_of(&output);
    let summary = stdout
        .lines()
        .find(|line| line.starts_with("forked="))
        .expect("the fork loop should report how many children it started");
    let forked: u64 = summary
        .trim_start_matches("forked=")
        .split(' ')
        .next()
        .expect("the summary should contain a count")
        .parse()
        .expect("the count should be a number");
    assert!(
        summary.contains("fail=Resource temporarily unavailable"),
        "fork should fail with EAGAIN once the limit is reached; got `{summary}`"
    );
    assert!(
        forked < 16,
        "the limit of 16 tasks should stop forking before 16 children; got `{summary}`"
    );
}

#[test]
fn guest_limits_are_the_defaults() {
    let fixture = Fixture::new("limits-default").expect("the fixture should be created");
    let script = started("ulimit -u; ulimit -n");
    let output = guest_output(
        &fixture.project(),
        None,
        &["/bin/bash", "-c", script.as_str()],
    );
    assert_eq!(
        stdout_of(&output),
        "guest-started\n128\n1024\n",
        "the default process limit is 128 and the default descriptor limit is 1024; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn guest_limits_follow_the_policy() {
    let fixture = Fixture::new("limits-policy").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        "[limits]\nmax_open_files = 64\nmax_processes = 16\n",
    );
    let script = started("ulimit -u; ulimit -n");
    let output = guest_output(
        &fixture.project(),
        Some(&config),
        &["/bin/bash", "-c", script.as_str()],
    );
    assert_eq!(
        stdout_of(&output),
        "guest-started\n16\n64\n",
        "the guest should run with the limits from the policy; stderr: {}",
        stderr_of(&output)
    );
}

/// bash prints the soft and hard CPU, address-space, and file-size limits; it reports `-v` and `-f`
/// in KiB outside POSIX mode.
const RESOURCE_LIMITS_SCRIPT: &str =
    "ulimit -t; ulimit -v; ulimit -f; ulimit -H -t; ulimit -H -v; ulimit -H -f";

#[test]
fn cpu_address_space_and_file_size_limits_follow_the_policy() {
    let fixture = Fixture::new("limits-resources").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        "[limits]\nmax_cpu_seconds = 60\nmax_address_space = 1073741824\nmax_file_size = 1048576\n",
    );
    let script = started(RESOURCE_LIMITS_SCRIPT);
    let output = guest_output(
        &fixture.project(),
        Some(&config),
        &["/bin/bash", "-c", script.as_str()],
    );
    assert_eq!(
        stdout_of(&output),
        "guest-started\n60\n1048576\n1024\n60\n1048576\n1024\n",
        "the guest should get equal soft and hard CPU, address-space, and file-size limits from the policy; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn cpu_address_space_and_file_size_limits_are_inherited_by_default() {
    let fixture = Fixture::new("limits-inherited").expect("the fixture should be created");
    let host = Command::new("/bin/bash")
        .args(["-c", RESOURCE_LIMITS_SCRIPT])
        .output()
        .expect("bash should report the host limits");
    let script = started(RESOURCE_LIMITS_SCRIPT);
    let output = guest_output(
        &fixture.project(),
        None,
        &["/bin/bash", "-c", script.as_str()],
    );
    assert_eq!(
        stdout_of(&output),
        format!("{GUEST_MARKER}\n{}", stdout_of(&host)),
        "without a policy the guest should keep the host's CPU, address-space, and file-size limits; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn write_past_the_file_size_limit_fails() {
    let fixture = Fixture::new("limits-file-size").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[limits]\nmax_file_size = 1048576\n");
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &started(
            "head -c 1048576 /dev/zero > /tmp/fits && echo fits-ok; head -c 1048577 /dev/zero > /tmp/over; echo over-rc=$?; wc -c < /tmp/over",
        ),
    );
    require_guest_started(&output);
    let stdout = stdout_of(&output);
    // `head` is killed by SIGXFSZ (25), so the shell reports 128 + 25.
    assert!(
        stdout.contains("fits-ok")
            && stdout.contains("over-rc=153")
            && stdout.ends_with("\n1048576\n"),
        "a file may grow to max_file_size, and a write past it should be stopped by SIGXFSZ at the limit; stdout: {stdout}; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn namespace_creation_is_denied() {
    let fixture = Fixture::new("namespace-clone").expect("the fixture should be created");
    let output = guest_output(
        &fixture.project(),
        None,
        &["/usr/bin/perl", "-e", NAMESPACE_PROBE],
    );
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("clone-result=-1 errno=Operation not permitted"),
        "clone with CLONE_NEWNET must fail with EPERM from the filter; stdout: {}",
        stdout_of(&output)
    );
}

#[test]
fn unshare_is_denied() {
    let fixture = Fixture::new("unshare").expect("the fixture should be created");
    let script = started("/usr/bin/unshare --user true");
    let output = shell_output(&fixture.project(), None, &script);
    require_guest_started(&output);
    assert!(
        !output.status.success() && stderr_of(&output).contains("Operation not permitted"),
        "unshare inside the guest must be denied; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn terminal_input_injection_is_denied() {
    let fixture = Fixture::new("tiocsti").expect("the fixture should be created");
    let output = guest_output(
        &fixture.project(),
        None,
        &["/usr/bin/perl", "-e", TIOCSTI_PROBE],
    );
    require_guest_started(&output);
    assert!(
        stdout_of(&output).contains("denied: Operation not permitted"),
        "TIOCSTI must be denied with EPERM by the filter, not fail with the kernel's ENOTTY; stdout: {}",
        stdout_of(&output)
    );
}

#[test]
fn root_filesystem_is_read_only() {
    let fixture = Fixture::new("root-ro").expect("the fixture should be created");
    let output = shell_output(&fixture.project(), None, &started("touch /newfile"));
    require_guest_started(&output);
    assert!(
        !output.status.success() && stderr_of(&output).contains("Read-only file system"),
        "the new root itself must be read-only; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn guest_exit_status_is_returned() {
    let fixture = Fixture::new("exit-status").expect("the fixture should be created");
    let output = shell_output(&fixture.project(), None, &started("exit 42"));
    require_guest_started(&output);
    assert_eq!(
        output.status.code(),
        Some(42),
        "carcel jail should return the guest's exit status"
    );
}

#[test]
fn missing_guest_is_reported() {
    let fixture = Fixture::new("missing-guest").expect("the fixture should be created");
    let output = guest_output(&fixture.project(), None, &["/no/such/guest"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not start the guest: No such file or directory"),
        "a guest that does not exist should be reported; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn malformed_invocations_print_usage() {
    let fixture = Fixture::new("usage").expect("the fixture should be created");
    let project_dir = fixture.project();
    let project = project_dir
        .to_str()
        .expect("the project path should be UTF-8");
    let cases: &[&[&str]] = &[
        &[],
        &[project],
        &[project, "/bin/true"],
        &[project, "--"],
        &["--"],
        &["--config"],
        &["--config", "a", "--config", "b", project, "--", "/bin/true"],
        &["--bogus", project, "--", "/bin/true"],
        &[project, project, "--", "/bin/true"],
    ];
    for arguments in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
            .arg("jail")
            .args(*arguments)
            .output()
            .expect("the carcel binary should start");
        assert!(
            !output.status.success()
                && stderr_of(&output).contains("usage: carcel jail [--config FILE] PROJECT"),
            "malformed arguments {arguments:?} should print usage; stderr: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn unknown_policy_key_is_refused() {
    let fixture = Fixture::new("policy-unknown-key").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[network]\nallow = true\n");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("invalid policy file")
            && stderr_of(&output).contains("unknown field `network`"),
        "an unknown policy key must be refused, not ignored; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn unknown_access_value_is_refused() {
    let fixture = Fixture::new("policy-access").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[project]\naccess = \"write\"\n");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success() && stderr_of(&output).contains("unknown variant `write`"),
        "an access value other than read-only or read-write must be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn zero_limits_are_refused() {
    let fixture = Fixture::new("policy-zero").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    let cases = [
        (
            "max_open_files",
            "`limits.max_open_files` must be greater than zero",
        ),
        (
            "max_processes",
            "`limits.max_processes` must be greater than zero",
        ),
        ("tmp_bytes", "`limits.tmp_bytes` must be greater than zero"),
        (
            "max_cpu_seconds",
            "`limits.max_cpu_seconds` must be greater than zero",
        ),
        (
            "max_address_space",
            "`limits.max_address_space` must be greater than zero",
        ),
        (
            "max_file_size",
            "`limits.max_file_size` must be greater than zero",
        ),
    ];
    for (key, message) in cases {
        write_policy(&config, &format!("[limits]\n{key} = 0\n"));
        let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
        assert!(
            !output.status.success() && stderr_of(&output).contains(message),
            "a zero `{key}` should be refused with `{message}`; stderr: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn missing_policy_file_is_refused() {
    let fixture = Fixture::new("policy-missing").expect("the fixture should be created");
    let config = fixture.file("missing.toml");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not resolve")
            && stderr_of(&output).contains("No such file or directory"),
        "a policy file that does not exist should be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn policy_path_that_is_a_directory_is_refused() {
    let fixture = Fixture::new("policy-directory").expect("the fixture should be created");
    let output = guest_output(&fixture.project(), Some(&fixture.root), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not read policy file")
            && stderr_of(&output).contains("Is a directory"),
        "a policy path that is a directory should fail to read; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn malformed_policy_is_refused() {
    let fixture = Fixture::new("policy-syntax").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "project = \n");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success() && stderr_of(&output).contains("invalid policy file"),
        "a policy file that is not valid TOML should be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn policy_inside_a_writable_project_is_refused() {
    let fixture = Fixture::new("policy-writable").expect("the fixture should be created");
    let config = fixture.project().join("policy.toml");
    write_policy(&config, "[project]\naccess = \"read-write\"\n");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success() && stderr_of(&output).contains("is inside the writable path"),
        "a policy the guest could rewrite must be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn policy_inside_a_read_only_project_is_accepted() {
    let fixture = Fixture::new("policy-readonly").expect("the fixture should be created");
    let config = fixture.project().join("policy.toml");
    write_policy(&config, "[limits]\nmax_processes = 32\n");
    let output = shell_output(&fixture.project(), Some(&config), &started("echo accepted"));
    require_guest_started(&output);
    assert_eq!(
        stdout_of(&output),
        "guest-started\naccepted\n",
        "a policy in a read-only project cannot be rewritten by the guest, so it is accepted; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn read_write_mount_of_the_carcel_directory_is_refused() {
    let fixture = Fixture::new("carcel-dir-rw").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        &format!(
            "[project]\naccess = \"read-write\"\n\n[[mount]]\nsource = '{}'\ntarget = \"/carcel-dir\"\naccess = \"read-write\"\n",
            carcel_directory().display()
        ),
    );
    let output = shell_output(&fixture.project(), Some(&config), "echo ran > /project/ran");
    assert!(
        output.status.code() == Some(1)
            && stderr_of(&output).contains("carcel executable")
            && stderr_of(&output).contains("is inside the writable path"),
        "a writable mount that holds the carcel binary should be refused with status 1; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        !fixture.project().join("ran").exists(),
        "the guest must not start when it could overwrite the carcel binary"
    );
}

#[test]
fn read_only_mount_of_the_carcel_directory_is_accepted() {
    let fixture = Fixture::new("carcel-dir-ro").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        &format!(
            "[[mount]]\nsource = '{}'\ntarget = \"/carcel-dir\"\n",
            carcel_directory().display()
        ),
    );
    let output = shell_output(
        &fixture.project(),
        Some(&config),
        &started("test -x /carcel-dir/carcel"),
    );
    require_guest_started(&output);
    assert!(
        output.status.success(),
        "a read-only mount of the carcel directory should be accepted and the guest should run; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn read_write_project_holding_a_carcel_copy_is_refused() {
    let fixture = Fixture::new("carcel-copy-rw").expect("the fixture should be created");
    let copy = fixture.project().join("carcel");
    fs::copy(env!("CARGO_BIN_EXE_carcel"), &copy)
        .expect("the carcel binary should be copied into the project");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[project]\naccess = \"read-write\"\n");
    let output = retry_while_busy(|| {
        Command::new(&copy)
            .args(["jail", "--config"])
            .arg(&config)
            .arg(fixture.project())
            .args(["--", "/bin/sh", "-c", "echo ran > /project/ran"])
            .output()
    })
    .expect("the copied carcel executable should start");
    assert!(
        output.status.code() == Some(1)
            && stderr_of(&output).contains("carcel executable")
            && stderr_of(&output).contains("is inside the writable path"),
        "a read-write project that holds the running carcel executable should be refused with status 1; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        !fixture.project().join("ran").exists(),
        "the guest must not start when the project holds the running carcel executable"
    );
}

#[test]
fn missing_project_is_refused() {
    let fixture = Fixture::new("project-missing").expect("the fixture should be created");
    let output = guest_output(&fixture.file("no-project"), None, &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not resolve")
            && stderr_of(&output).contains("No such file or directory"),
        "a project directory that does not exist should be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn project_that_is_a_file_is_refused() {
    let fixture = Fixture::new("project-file").expect("the fixture should be created");
    let output = guest_output(&fixture.project().join("readme.txt"), None, &["/bin/true"]);
    assert!(
        !output.status.success() && stderr_of(&output).contains("is not a directory"),
        "a project path that is a file should be refused; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn launcher_failure_is_reported_and_leaves_no_staging_root() {
    let fixture = Fixture::new("launcher-missing").expect("the fixture should be created");
    let empty_path = fixture.file("empty-path");
    fs::create_dir(&empty_path).expect("the empty PATH directory should be created");
    let output = jail_command(&fixture.project(), None)
        .args(["/bin/true"])
        .env("PATH", &empty_path)
        .env("TMPDIR", &fixture.root)
        .output()
        .expect("the carcel binary should start");
    let staging_roots = fs::read_dir(&fixture.root)
        .expect("the fixture root should stay readable")
        .map(|entry| entry.expect("the directory entry should be readable"))
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("carcel-run-")
        })
        .count();
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not start the namespace launcher"),
        "a missing unshare should be reported as a launcher failure; stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        staging_roots, 0,
        "a failed launch should remove the staging root it created"
    );
}

#[test]
fn invalid_egress_allowlist_is_refused_before_launch() {
    let fixture = Fixture::new("egress-invalid-entry").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:0\"]\n");
    let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("invalid `egress.allow` entry `example.com:0`")
            && !stderr_of(&output).contains("unshare"),
        "an invalid egress destination should fail before any process is launched; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn egress_refuses_a_temp_path_that_is_not_a_directory() {
    let fixture = Fixture::new("egress-temp-file").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    let temp_file = fixture.file("not-a-directory");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    fs::write(&temp_file, "blocker").expect("the TMPDIR blocker should be written");
    let output = jail_command(&fixture.project(), Some(&config))
        .arg("/bin/true")
        .env("TMPDIR", &temp_file)
        .output()
        .expect("the carcel binary should start");
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("create the private relay directory"),
        "egress should fail closed when TMPDIR is not a directory; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn egress_pipe_creation_failures_are_reported() {
    for (limit, context) in [
        (4, "create the host relay control pipe"),
        (6, "create the host relay readiness pipe"),
    ] {
        let fixture = Fixture::new("egress-pipe-limit").expect("the fixture should be created");
        let config = fixture.file("policy.toml");
        write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
        let output = jail_command_with_open_file_limit(&fixture.project(), Some(&config), limit)
            .arg("/bin/true")
            .env("TMPDIR", &fixture.root)
            .output()
            .expect("the carcel binary should start");
        assert!(
            !output.status.success() && stderr_of(&output).contains(context),
            "relay startup should report {context} at descriptor limit {limit}; stderr: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn egress_runtime_mount_targets_cannot_be_overridden() {
    for target in ["/carcel", "/run/carcel-egress"] {
        let fixture =
            Fixture::new("egress-target-conflict").expect("the fixture should be created");
        let config = fixture.file("policy.toml");
        let policy = format!(
            "[egress]\nallow = [\"example.com:443\"]\n\n[[mount]]\nsource = \"/usr\"\ntarget = \"{target}\"\n"
        );
        write_policy(&config, &policy);
        let output = jail_command(&fixture.project(), Some(&config))
            .arg("/bin/true")
            .env("TMPDIR", &fixture.root)
            .output()
            .expect("the carcel binary should start");
        assert!(
            !output.status.success()
                && stderr_of(&output).contains("mount target")
                && stderr_of(&output).contains("conflicts"),
            "egress runtime paths should not be shadowed by policy mounts at {target}; stderr: {}",
            stderr_of(&output)
        );
        let leftover_relay_directories = fs::read_dir(&fixture.root)
            .expect("the fixture root should stay readable")
            .map(|entry| entry.expect("the directory entry should be readable"))
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("carcel-egress-")
            })
            .count();
        assert_eq!(
            leftover_relay_directories, 0,
            "a rejected runtime mount should clean up its private relay directory"
        );
    }
}

#[test]
fn relay_startup_without_a_socket_directory_fails_its_readiness_check() {
    let fixture = Fixture::new("egress-readiness-eof").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    let mut policy = String::from("[egress]\nallow = [\"example.com:443\"]\n");
    for index in 0..5000 {
        policy.push_str(&format!(
            "\n[[mount]]\nsource = \"/usr\"\ntarget = \"/egress-test/{index:04}\"\n"
        ));
    }
    write_policy(&config, &policy);
    let mut child = jail_command(&fixture.project(), Some(&config))
        .arg("/bin/true")
        .env("TMPDIR", &fixture.root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the carcel binary should start");
    assert!(
        remove_relay_directory_before_socket(&mut child, &fixture.root)
            .expect("the relay directory should be observable"),
        "the test should remove the private directory before the relay binds"
    );
    let output = child
        .wait_with_output()
        .expect("carcel should report the relay readiness failure");
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("egress relay did not print its readiness line"),
        "the parent should fail closed when the relay exits before readiness; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn egress_relay_startup_fails_when_the_running_executable_is_removed() {
    let fixture = Fixture::new("egress-executable-removed").expect("the fixture should be created");
    let config = fixture.file("policy.fifo");
    let fifo = Command::new("mkfifo")
        .arg(&config)
        .status()
        .expect("mkfifo should be available");
    assert!(fifo.success(), "the policy FIFO should be created");
    let mut policy_pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&config)
        .expect("the FIFO should open without blocking");
    policy_pipe
        .write_all(b"[egress]\nallow = [\"example.com:443\"]\n")
        .expect("the policy should be queued in the FIFO");
    let executable = fixture.file("carcel-copy");
    let copied = Command::new("cp")
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .arg(&executable)
        .status()
        .expect("cp should be available");
    assert!(
        copied.success(),
        "a private executable copy should be created"
    );
    let mut child = Command::new(&executable)
        .args(["jail", "--config"])
        .arg(&config)
        .arg(fixture.project())
        .args(["--", "/bin/true"])
        .env("TMPDIR", &fixture.root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the copied carcel executable should start");
    assert!(
        wait_for_fifo_open(&mut child, &config).expect("the child FIFO should be observable"),
        "carcel should open the policy FIFO before relay startup"
    );
    fs::remove_file(&executable).expect("the running executable copy should be removed");
    drop(policy_pipe);
    let output = child
        .wait_with_output()
        .expect("carcel should report the relay spawn failure");
    assert!(
        !output.status.success() && stderr_of(&output).contains("start the host relay"),
        "a removed executable should fail relay startup instead of launching unsandboxed; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn missing_proc_self_exe_is_reported_before_egress_starts() {
    let fixture = Fixture::new("egress-no-proc").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    // An empty tmpfs over /proc hides /proc/self/exe, which carcel reads to find its own binary.
    // `--map-root-user` uses the same user mapping as the real launcher.
    let output = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--",
            "/bin/sh",
            "-c",
            "mount -t tmpfs none /proc && exec \"$@\"",
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .args(["jail", "--config"])
        .arg(&config)
        .arg(fixture.project())
        .args(["--", "/bin/true"])
        .env("TMPDIR", &fixture.root)
        .output()
        .expect("unshare should start the carcel binary");
    assert!(
        !output.status.success() && stderr_of(&output).contains("/proc/self/exe"),
        "a missing /proc/self/exe should fail the jail before egress starts; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn proxy_environment_variables_cannot_be_passed_from_the_host() {
    let fixture = Fixture::new("proxy-env-rejected").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    for name in ["HTTPS_PROXY", "https_proxy"] {
        write_policy(&config, &format!("[env]\npass = [\"{name}\"]\n"));
        let output = guest_output(&fixture.project(), Some(&config), &["/bin/true"]);
        assert!(
            !output.status.success()
                && stderr_of(&output).contains(&format!("`env.pass` entry `{name}`"))
                && !stderr_of(&output).contains("unshare"),
            "host proxy variable `{name}` should not override jail policy; stderr: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn egress_proxy_environment_and_allowlisted_connect_work() {
    let fixture = Fixture::new("egress-allowed").expect("the fixture should be created");
    let listener = TcpListener::bind("127.0.0.1:0").expect("the test upstream should bind");
    listener
        .set_nonblocking(true)
        .expect("the test upstream should allow nonblocking accept");
    let port = listener
        .local_addr()
        .expect("the upstream address should exist")
        .port();
    let upstream = thread::spawn(move || -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut connection, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        };
        let mut request = [0_u8; 4];
        connection.read_exact(&mut request)?;
        assert_eq!(
            request, *b"ping",
            "the upstream should receive tunnel bytes"
        );
        connection.write_all(b"pong")?;
        Ok(())
    });

    let config = fixture.file("policy.toml");
    write_policy(
        &config,
        &format!("[egress]\nallow = [\"127.0.0.1:{port}\"]\n"),
    );
    let script = format!(
        r#"print "guest-started\n";
use IO::Socket::INET;
my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => 3128, Proto => "tcp") or die "proxy connect: $!\n";
$s->autoflush(1);
print $s "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n";
my $status = <$s> // "";
while (my $header = <$s>) {{ last if $header eq "\r\n"; }}
print "status=$status";
print "proxy=$ENV{{HTTPS_PROXY}}|$ENV{{https_proxy}}\n";
print $s "ping";
shutdown($s, 1);
my $body = "";
while (1) {{
    my $count = read($s, my $buffer, 1024);
    die "upstream read: $!\n" unless defined $count;
    last if $count == 0;
    $body .= $buffer;
}}
print "body=$body\n";
"#
    );
    let output = guest_output(
        &fixture.project(),
        Some(&config),
        &["/usr/bin/perl", "-e", &script],
    );
    let upstream_result = upstream
        .join()
        .expect("the upstream thread should not panic");
    require_guest_started(&output);
    upstream_result.expect("the allowlisted relay should reach the upstream");
    assert!(
        output.status.success()
            && stdout_of(&output).contains("status=HTTP/1.1 200 Connection established")
            && stdout_of(&output).contains("proxy=http://127.0.0.1:3128|http://127.0.0.1:3128")
            && stdout_of(&output).contains("body=pong"),
        "the configured proxy should tunnel the allowed destination both ways; stdout: {}; stderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
}

#[test]
fn egress_relay_rejects_connect_to_an_unlisted_destination() {
    let fixture = Fixture::new("egress-denied").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    let script = r#"print "guest-started\n";
use IO::Socket::INET;
my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => 3128, Proto => "tcp") or die "proxy connect: $!\n";
$s->autoflush(1);
print $s "CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example:443\r\n\r\n";
my $status = <$s> // "";
print "status=$status";
"#;
    let output = guest_output(
        &fixture.project(),
        Some(&config),
        &["/usr/bin/perl", "-e", script],
    );
    require_guest_started(&output);
    assert!(
        output.status.success() && stdout_of(&output).contains("status=HTTP/1.1 403 Forbidden"),
        "the host relay should deny destinations outside the allowlist; stdout: {}; stderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
}

#[test]
fn relay_shutdown_failure_after_guest_success_is_reported() {
    let fixture = Fixture::new("egress-shutdown-error").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    let stderr = OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("the full device should open for writing");
    let mut child = jail_command(&fixture.project(), Some(&config))
        .args(["/bin/sh", "-c", "printf 'guest-started\\n'; sleep 1"])
        .env("TMPDIR", &fixture.root)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("the carcel binary should start");
    let socket = wait_for_relay_socket(&mut child, &fixture.root)
        .expect("the relay socket should be observable")
        .expect("the relay should start before the guest");
    let response = request_denied_destination(&socket)
        .expect("the host relay should answer the denied CONNECT request");
    assert!(
        response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
        "the relay should reject the unlisted destination before reporting its failure"
    );
    let output = child
        .wait_with_output()
        .expect("the jail should finish after the guest exits");
    assert!(
        !output.status.success() && stdout_of(&output).contains(GUEST_MARKER),
        "a relay shutdown error should fail the jail even after its guest succeeds; stdout: {}",
        stdout_of(&output)
    );
}

#[test]
fn launch_and_relay_shutdown_failures_are_both_reported() {
    let fixture =
        Fixture::new("egress-launch-shutdown-error").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    // Give carcel an ignored SIGCHLD disposition. The kernel then reaps the launcher and the
    // relay without keeping a status, so each `Child::wait` fails with ECHILD and both the
    // launch and the relay shutdown report an error. `env --ignore-signal=CHLD` sets the
    // disposition portably; a shell `trap '' CHLD` is not reliable because dash resets it to
    // the default instead of ignoring it. The guest may still run before carcel loses its
    // status, so it is `/bin/true`, which prints nothing.
    let output = Command::new("/usr/bin/env")
        .args(["--ignore-signal=CHLD"])
        .arg(env!("CARGO_BIN_EXE_carcel"))
        .args(["jail", "--config"])
        .arg(&config)
        .arg(fixture.project())
        .args(["--", "/bin/true"])
        .env("TMPDIR", &fixture.root)
        .output()
        .expect("the carcel binary should start");
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("jail launch failed")
            && stderr_of(&output).contains("egress relay shutdown failed"),
        "a failed launch and a failed relay shutdown should both be reported; stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn egress_does_not_allow_direct_guest_connections() {
    let fixture = Fixture::new("egress-direct-denied").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    let script = r#"print "guest-started\n";
use IO::Socket::INET;
my $direct = IO::Socket::INET->new(PeerAddr => "198.51.100.1", PeerPort => 443, Proto => "tcp", Timeout => 1);
print defined($direct) ? "direct-connected\n" : "direct-denied\n";
"#;
    let output = guest_output(
        &fixture.project(),
        Some(&config),
        &["/usr/bin/perl", "-e", script],
    );
    require_guest_started(&output);
    assert!(
        output.status.success() && stdout_of(&output).contains("direct-denied"),
        "enabling loopback for the proxy must not create a direct network route; stdout: {}; stderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
}

#[test]
fn egress_relay_and_staging_directories_are_cleaned_after_launch_failure() {
    let fixture = Fixture::new("egress-cleanup").expect("the fixture should be created");
    let config = fixture.file("policy.toml");
    write_policy(&config, "[egress]\nallow = [\"example.com:443\"]\n");
    let empty_path = fixture.file("empty-path");
    fs::create_dir(&empty_path).expect("the empty PATH directory should be created");
    let output = jail_command(&fixture.project(), Some(&config))
        .args(["/bin/true"])
        .env("PATH", &empty_path)
        .env("TMPDIR", &fixture.root)
        .output()
        .expect("the carcel binary should start");
    let leftover_directories = fs::read_dir(&fixture.root)
        .expect("the fixture root should stay readable")
        .map(|entry| entry.expect("the directory entry should be readable"))
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("carcel-egress-") || name.starts_with("carcel-run-")
        })
        .count();
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("could not start the namespace launcher"),
        "the missing launcher should fail after the relay starts; stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        leftover_directories, 0,
        "the relay socket directory and staging root should be removed after failure"
    );
}
