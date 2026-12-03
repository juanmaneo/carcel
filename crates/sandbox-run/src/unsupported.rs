//! Jail backend for platforms without one. Both entry points refuse to run, so a command never
//! executes unjailed here. No non-Linux backend exists, so this refusal is not verified on any
//! platform beyond compiling it.

use crate::error::RunError;
use crate::plan::Plan;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitStatus};

/// Refuses to launch the namespace launcher on this platform.
///
/// # Errors
///
/// Always returns [`RunError::Unsupported`].
pub fn launch(_self_exe: &Path, _enter_arguments: &[OsString]) -> Result<ExitStatus, RunError> {
    Err(RunError::Unsupported)
}

/// Refuses to build the root or run the guest on this platform.
///
/// # Errors
///
/// Always returns [`RunError::Unsupported`].
pub fn enter(_plan: &Plan, _new_root: &Path, _guest: Command) -> Result<ExitStatus, RunError> {
    Err(RunError::Unsupported)
}
