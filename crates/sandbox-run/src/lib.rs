//! Native launcher: namespace plan, root construction, and guest exec, with one jail backend per
//! OS.
//!
//! The planning types are portable. Linux is the only platform with a jail backend. Namespace
//! creation and root switching happen in a child process that `unshare(1)` starts, so this
//! crate contains no `unsafe`. Confinement comes from the user, mount, PID, UTS, IPC, and
//! network namespaces, from `pivot_root` with a detached old root, and from a seccomp policy
//! that the guest runs under. Every other platform returns [`RunError::Unsupported`] from
//! [`launch`] and [`enter`], so a command is never run unjailed there. Those platforms are not
//! verified.

mod error;
mod plan;

#[cfg(target_os = "linux")]
mod enter;
#[cfg(target_os = "linux")]
mod launch;
#[cfg(not(target_os = "linux"))]
mod unsupported;

pub use error::RunError;
pub use plan::{Helper, Mount, MountKind, Plan, PlanBuilder, ProcessPolicy, Tmpfs};

/// Exact line that a helper must write to stdout before the guest starts.
pub const HELPER_READY: &str = "ready\n";

#[cfg(target_os = "linux")]
pub use enter::{enter, enter_namespace};
#[cfg(target_os = "linux")]
pub use launch::{UNSHARE_PROGRAM, launch, launch_command};

#[cfg(not(target_os = "linux"))]
pub use unsupported::{enter, launch};
