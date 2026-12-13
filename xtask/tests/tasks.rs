use std::path::{Path, PathBuf};

use xtask::XtaskError;

#[test]
fn unknown_task_is_rejected_with_its_name() {
    let result = xtask::run("nope", Path::new("."));

    assert!(
        matches!(&result, Err(XtaskError::UnknownTask(name)) if name == "nope"),
        "an unknown task should be rejected with its name, got {result:?}"
    );
}

#[test]
fn help_task_succeeds_without_running_any_tool() {
    assert!(
        xtask::run("help", Path::new(".")).is_ok(),
        "the help task should succeed without running cargo"
    );
}

#[test]
fn workspace_root_contains_the_workspace_manifest() {
    let root = xtask::workspace_root().expect("the xtask crate should have a workspace root");

    assert!(
        root.join("Cargo.toml").is_file(),
        "the workspace root should contain the workspace Cargo.toml"
    );
}

#[test]
fn cli_defaults_to_help() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
        .output()
        .expect("xtask should launch");
    assert!(output.status.success(), "default help should succeed");
    assert!(
        output.stdout.starts_with(b"Usage:"),
        "default output should be help"
    );
}

#[test]
fn cli_rejects_unknown_task() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("unknown-test-task")
        .output()
        .expect("xtask should launch");
    assert!(!output.status.success(), "unknown tasks should fail");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unknown-test-task"),
        "diagnostics should name the task"
    );
}

#[cfg(unix)]
mod fake_cargo {
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::Mutex;

    use xtask::XtaskError;

    /// The binary writes into the real workspace `target/`, so runs must not overlap.
    static WORKSPACE: Mutex<()> = Mutex::new(());

    const SCRIPT: &str = "#!/bin/sh\n\
        if [ \"$1\" = llvm-cov ]; then /bin/rm -f \"$5\" || exit 1; if [ -n \"$FAKE_REPORT\" ]; then printf '%s' \"$FAKE_REPORT\" > \"$5\"; fi; fi\n\
        if [ \"$1\" = \"$FAKE_FAIL_ON\" ]; then exit 1; fi\n\
        exit 0\n";

    fn fake_dir(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir_all(&dir).expect("the fake directory should be creatable");
        let cargo = dir.join("cargo");
        fs::write(&cargo, SCRIPT).expect("the fake cargo should be writable");
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755))
            .expect("the fake cargo should be made executable");
        dir
    }

    fn report(count: u64) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tasks.rs");
        let path = path.to_str().expect("the test path should be UTF-8");
        serde_json::json!({ "data": [{
            "files": [{ "filename": path }],
            "functions": [{ "filenames": [path], "regions": [[1, 1, 1, 5, count, 0, 0, 0]] }]
        }] })
        .to_string()
    }

    fn run(path_dir: &Path, task: &str, fail_on: &str, report: &str) -> Output {
        let _guard = WORKSPACE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg(task)
            .env("PATH", path_dir)
            .env("FAKE_FAIL_ON", fail_on)
            .env("FAKE_REPORT", report)
            .output()
            .expect("xtask should launch")
    }

    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    #[test]
    fn security_succeeds_when_both_tools_pass() {
        let output = run(&fake_dir("ok"), "security", "", "");
        assert!(
            output.status.success(),
            "passing tools should pass the gate"
        );
    }

    #[test]
    fn security_fails_when_deny_fails() {
        let output = run(&fake_dir("deny"), "security", "deny", "");
        assert!(!output.status.success(), "a deny failure should fail");
        assert!(
            stderr(&output).contains("deny"),
            "the failing command should be named"
        );
    }

    #[test]
    fn security_fails_when_audit_fails() {
        let output = run(&fake_dir("audit"), "security", "audit", "");
        assert!(!output.status.success(), "an audit failure should fail");
    }

    #[test]
    fn missing_cargo_is_a_start_error() {
        let empty = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("empty-path");
        fs::create_dir_all(&empty).expect("the empty directory should be creatable");
        let output = run(&empty, "security", "", "");
        assert!(
            stderr(&output).contains("could not be started"),
            "a missing cargo should be a start error"
        );
    }

    #[test]
    fn coverage_passes_on_a_fully_covered_report() {
        let output = run(&fake_dir("cov-ok"), "coverage", "", &report(1));
        assert!(output.status.success(), "a covered report should pass");
    }

    #[test]
    fn coverage_fails_on_an_uncovered_report() {
        let output = run(&fake_dir("cov-miss"), "coverage", "", &report(0));
        assert!(
            stderr(&output).contains("below 100%"),
            "a missed region should fail the gate"
        );
        assert!(
            stderr(&output).contains("region not covered"),
            "the miss should be listed"
        );
    }

    #[test]
    fn coverage_fails_when_llvm_cov_fails() {
        let output = run(&fake_dir("cov-fail"), "coverage", "llvm-cov", &report(1));
        assert!(!output.status.success(), "a failing llvm-cov should fail");
    }

    #[test]
    fn coverage_rejects_a_malformed_report() {
        let output = run(&fake_dir("cov-bad"), "coverage", "", "not json");
        assert!(
            stderr(&output).contains("invalid llvm-cov"),
            "bad JSON should be reported"
        );
    }

    #[test]
    fn ci_runs_security_then_coverage() {
        let output = run(&fake_dir("ci-ok"), "ci", "", &report(1));
        assert!(
            output.status.success(),
            "ci should pass when both gates pass"
        );
        let failed = run(&fake_dir("ci-fail"), "ci", "audit", &report(1));
        assert!(
            !failed.status.success(),
            "ci should stop at a failing security gate"
        );
    }

    #[test]
    fn coverage_reports_a_root_that_cannot_hold_the_report_directory() {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("file-root");
        fs::write(&root, "x").expect("the file root should be writable");
        let result = xtask::run("coverage", &root);
        assert!(
            matches!(result, Err(XtaskError::Io { .. })),
            "got {result:?}"
        );
    }

    #[test]
    fn coverage_rejects_a_non_utf8_root() {
        let name = std::ffi::OsStr::from_bytes(b"non-utf8-\xff");
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let result = xtask::run("coverage", &root);
        assert!(
            matches!(result, Err(XtaskError::NonUtf8Path(_))),
            "got {result:?}"
        );
    }

    #[test]
    fn coverage_reports_a_missing_report_file() {
        let output = run(&fake_dir("cov-nofile"), "coverage", "", "");
        assert!(
            stderr(&output).contains("could not access"),
            "a missing report should be reported as an access error"
        );
    }
}

fn clean_fixture(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    if root.exists() {
        std::fs::remove_dir_all(&root).expect("the old fixture should be removable");
    }
    let nested = root.join("crates/inner");
    std::fs::create_dir_all(root.join(".git")).expect("the git directory should be creatable");
    std::fs::create_dir_all(&nested).expect("the nested directory should be creatable");
    std::fs::write(root.join("default_1.profraw"), b"").expect("profraw should be writable");
    std::fs::write(nested.join("default_2.profraw"), b"").expect("profraw should be writable");
    std::fs::write(root.join(".git/keep.profraw"), b"").expect("git profraw should be writable");
    std::fs::create_dir_all(root.join("target")).expect("the target directory should be creatable");
    std::fs::write(root.join("target/build.profraw"), b"")
        .expect("target profraw should be writable");
    std::fs::write(nested.join("Cargo.lock"), b"").expect("source file should be writable");
    root
}

#[test]
fn clean_profraw_removes_profiles_and_skips_git_and_target() {
    let root = clean_fixture("clean-profraw");

    xtask::run("clean-profraw", &root).expect("cleaning should succeed");

    assert!(
        !root.join("default_1.profraw").exists(),
        "top-level profile should be removed"
    );
    assert!(
        !root.join("crates/inner/default_2.profraw").exists(),
        "nested profile should be removed"
    );
    assert!(
        root.join(".git/keep.profraw").exists(),
        "profiles inside .git should be kept"
    );
    assert!(
        root.join("target/build.profraw").exists(),
        "profiles inside target should be kept"
    );
    assert!(
        root.join("crates/inner/Cargo.lock").exists(),
        "other files should be kept"
    );
}

#[cfg(unix)]
#[test]
fn clean_profraw_reports_a_profile_it_cannot_remove() {
    use std::os::unix::fs::PermissionsExt;

    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("clean-locked");
    let locked = root.join("locked");
    let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&locked).expect("the locked directory should be creatable");
    std::fs::write(locked.join("default_3.profraw"), b"").expect("profraw should be writable");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
        .expect("the directory should become read-only");

    let result = xtask::run("clean-profraw", &root);

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .expect("the directory should be restored for cleanup");
    assert!(
        matches!(result, Err(XtaskError::Io { .. })),
        "a profile that cannot be removed should be an access error, got {result:?}"
    );
}

#[test]
fn clean_profraw_reports_an_unreadable_directory() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("clean-missing-root");
    let _ = std::fs::remove_dir_all(&root);
    let result = xtask::run("clean-profraw", &root);
    assert!(
        matches!(result, Err(XtaskError::Io { .. })),
        "a missing root should be an access error, got {result:?}"
    );
}

#[test]
fn help_aliases_succeed() {
    for alias in ["--help", "-h"] {
        assert!(
            xtask::run(alias, Path::new(".")).is_ok(),
            "`{alias}` should print help"
        );
    }
}
