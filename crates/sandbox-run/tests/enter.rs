#![cfg(target_os = "linux")]

//! `enter_namespace` changes the calling process's root, so each scenario re-runs this test
//! binary under `launch_command` and the child entry point performs the call.

use sandbox_run::{PlanBuilder, RunError, enter_namespace, launch_command};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const SCENARIO_ENV: &str = "CARCEL_ENTER_SCENARIO";
const BASE_ENV: &str = "CARCEL_ENTER_BASE";
const CHILD_TEST: &str = "child_entry";

fn run_scenario(scenario: &str) -> io::Result<()> {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("enter-{scenario}"));
    fs::create_dir_all(base.join("ro"))?;
    fs::create_dir_all(base.join("rw"))?;
    fs::create_dir_all(base.join("root"))?;
    fs::write(base.join("ro/file"), "hello")?;
    fs::write(base.join("regular-file"), "")?;

    let arguments: Vec<OsString> = ["--exact", CHILD_TEST, "--nocapture"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let output = launch_command(&std::env::current_exe()?, &arguments)
        .env(SCENARIO_ENV, scenario)
        .env(BASE_ENV, &base)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "scenario `{scenario}` failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

#[test]
fn enters_root_with_binds_and_detaches_host_root() {
    run_scenario("success").expect("the child should enter the planned root");
}

#[test]
fn missing_bind_source_is_a_syscall_error() {
    run_scenario("missing_source").expect("a missing source should fail with a syscall error");
}

#[test]
fn mount_point_under_a_file_is_a_syscall_error() {
    run_scenario("target_under_file").expect("an uncreatable mount point should fail");
}

#[test]
fn old_root_under_a_file_is_a_syscall_error() {
    run_scenario("old_root_under_file").expect("an uncreatable old-root mount point should fail");
}

#[test]
fn child_entry() -> Result<(), Box<dyn std::error::Error>> {
    let Ok(scenario) = std::env::var(SCENARIO_ENV) else {
        return Ok(());
    };
    let base = PathBuf::from(std::env::var(BASE_ENV)?);
    match scenario.as_str() {
        "success" => child_success(&base),
        "missing_source" => child_expect_syscall_error(
            &base.join("missing"),
            &base.join("root"),
            "bind a host directory",
        ),
        "target_under_file" => child_expect_syscall_error(
            &base.join("ro"),
            &base.join("regular-file"),
            "create a mount point",
        ),
        "old_root_under_file" => {
            let new_root = base.join("old-root-blocked");
            fs::create_dir_all(&new_root)?;
            fs::write(new_root.join(".carcel-old-root"), "")?;
            child_expect_syscall_error(
                &base.join("ro"),
                &new_root,
                "create the old-root mount point",
            )
        }
        other => Err(format!("unknown scenario `{other}`").into()),
    }
}

fn child_success(base: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = PlanBuilder::new();
    builder.read_only_bind(base.join("ro"), "/ro")?;
    builder.bind(base.join("rw"), "/rw")?;
    // LLVM writes its profile at exit, after the host root has been detached.
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        let profile_path = std::path::absolute(profile)?;
        let profile_dir = profile_path
            .parent()
            .expect("profile should have a directory");
        builder.bind(
            profile_dir,
            profile_dir
                .to_str()
                .expect("profile directory should be UTF-8"),
        )?;
    }
    let plan = builder.build()?;
    enter_namespace(&plan, &base.join("root"))?;

    assert_eq!(
        fs::read_to_string("/ro/file")?,
        "hello",
        "ro bind is visible"
    );
    fs::write("/rw/new", "x")?;
    assert!(
        fs::write("/ro/new", "x").is_err(),
        "a read-only bind must reject writes"
    );
    assert!(
        !Path::new("/.carcel-old-root").exists(),
        "the host root must be detached and removed"
    );
    Ok(())
}

fn child_expect_syscall_error(
    source: &Path,
    new_root: &Path,
    expected_context: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = PlanBuilder::new();
    builder.bind(source, "/data")?;
    let plan = builder.build()?;
    match enter_namespace(&plan, new_root) {
        Err(RunError::Syscall { context, .. }) if context == expected_context => Ok(()),
        other => Err(format!("expected a syscall error, got {other:?}").into()),
    }
}
