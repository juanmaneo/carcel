//! Bubblewrap-style native launcher: namespace plan, root construction, and guest exec.
//!
//! The planning types are portable. Namespace creation and root switching are Linux-only and
//! happen in a child process that `unshare(1)` starts, so this crate contains no `unsafe`.
//! Confinement comes from the user, mount, PID, UTS, IPC, and network namespaces together with
//! `pivot_root` and a detached old root. Without namespace support, `run` fails closed.

mod error;
mod plan;

#[cfg(target_os = "linux")]
mod enter;
#[cfg(target_os = "linux")]
mod launch;

pub use error::RunError;
pub use plan::{Mount, MountKind, Plan, PlanBuilder};

#[cfg(target_os = "linux")]
pub use enter::enter_namespace;
#[cfg(target_os = "linux")]
pub use launch::{UNSHARE_PROGRAM, launch_command};
