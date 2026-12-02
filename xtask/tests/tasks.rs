use std::path::Path;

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
