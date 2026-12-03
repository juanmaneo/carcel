#![cfg(target_os = "linux")]

//! `enter_namespace` changes the calling process's root, so each scenario re-runs this test
//! binary under `unshare` and the ignored `child_entry` test performs the call. The child prints
//! `scenario-ok:<name>` only after its checks pass, so a scenario that never ran cannot pass.

use rustix::mount::{MountFlags, mount};
use sandbox_run::{Plan, PlanBuilder, RunError, UNSHARE_PROGRAM, enter_namespace, launch_command};
use std::env::{self, VarError};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static FIXTURE_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Private, uniquely named fixture directory, removed on drop.
struct Fixture(PathBuf);

impl Fixture {
    /// `create_dir` fails on any existing entry (including a planted symlink), so the
    /// directory is guaranteed fresh; mode 0700 keeps other users out.
    fn new(scenario: &str) -> io::Result<Self> {
        loop {
            let serial = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("enter-{scenario}-{}-{serial}", std::process::id()));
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
fn read_only_remount_of_a_nodev_source_is_reported() {
    run_scenario("read_only_nodev_source");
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
        "read_only_nodev_source" => {
            let nodev = base.join("nodev");
            fs::create_dir(&nodev)?;
            mount("tmpfs", &nodev, "tmpfs", MountFlags::NODEV, c"")?;
            // A nested user namespace locks the NODEV flag of the inherited tmpfs mount, so the
            // read-only remount that would clear it is refused.
            nested_scenario("read_only_nodev_nested", &base)?;
        }
        "read_only_nodev_nested" => {
            let mut builder = PlanBuilder::new();
            builder.read_only_bind(base.join("nodev"), "/data")?;
            add_profile_directory(&mut builder)?;
            child_expect_failure(
                &builder.build()?,
                &base.join("root"),
                "remount a bind read-only",
            )?;
        }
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
    add_profile_directory(&mut builder)?;
    enter_namespace(&builder.build()?, &base.join("root"))?;

    assert_eq!(
        fs::read_to_string("/ro/file")?,
        "hello",
        "ro bind is visible"
    );
    fs::write("/rw/new", "x")?;
    let ro_error = fs::write("/ro/new", "x").expect_err("a read-only bind must reject writes");
    assert_eq!(
        ro_error.kind(),
        io::ErrorKind::ReadOnlyFilesystem,
        "the ro bind must fail with EROFS"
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
