#![cfg(not(target_os = "linux"))]

use sandbox_run::{PlanBuilder, RunError, enter, launch};
use std::path::Path;
use std::process::Command;

#[test]
fn launch_refuses_to_run_without_a_jail() {
    let outcome = launch(Path::new("/usr/bin/carcel"), &[]);
    assert!(
        matches!(outcome, Err(RunError::Unsupported)),
        "launch must refuse on this platform, got {outcome:?}"
    );
}

#[test]
fn enter_refuses_to_run_the_guest_unjailed() {
    let plan = PlanBuilder::new()
        .build()
        .expect("an empty plan should build");
    let outcome = enter(&plan, Path::new("/"), Command::new("/bin/true"));
    assert!(
        matches!(outcome, Err(RunError::Unsupported)),
        "enter must refuse on this platform, got {outcome:?}"
    );
}
