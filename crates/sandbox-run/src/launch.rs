use crate::error::RunError;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitStatus};

/// Program that creates the namespaces. Namespace creation needs `unshare(2)` with
/// `CLONE_NEWUSER` and a uid map, which the launcher reaches through util-linux `unshare`
/// instead of calling `unshare(2)` directly, so this crate stays free of `unsafe`.
pub const UNSHARE_PROGRAM: &str = "unshare";

/// Program that sets the parent-death signal of `unshare` and then runs it. It is util-linux
/// `setpriv`, because setting the signal in the child needs `CommandExt::pre_exec`, which is
/// unsafe.
const SETPRIV_PROGRAM: &str = "setpriv";

/// Runs `enter_arguments` under the namespaces of [`launch_command`] and returns the status of
/// the process that ran them.
///
/// # Errors
///
/// Returns [`RunError::Launch`] when the launcher program cannot be started. A launched process
/// that fails is reported through its status, not as an error.
pub fn launch(self_exe: &Path, enter_arguments: &[OsString]) -> Result<ExitStatus, RunError> {
    launch_command(self_exe, enter_arguments)
        .status()
        .map_err(|source| RunError::Launch { source })
}

/// Builds the command that runs `enter_arguments` under fresh user, mount, PID, UTS, IPC, and
/// network namespaces. The child runs as root inside the user namespace, mapped to the caller's
/// real uid outside it.
///
/// `self_exe` is the carcel binary that performs the in-namespace setup. The network namespace
/// is created empty, so the guest has no interfaces and no route to the host network.
///
/// The command is `setpriv --pdeathsig KILL -- unshare --kill-child ...`, so the namespaces die
/// with carcel. `setpriv` makes the kernel send SIGKILL to `unshare` when the thread that spawned
/// the command exits. `--kill-child` makes the forked child, which is PID 1 of the new PID
/// namespace, receive SIGKILL when `unshare` dies, and the kernel then ends every process in that
/// namespace. Spawn the command from a thread that lives as long as the jail, because the signal
/// fires when that thread exits.
#[must_use]
pub fn launch_command(self_exe: &Path, enter_arguments: &[OsString]) -> Command {
    let mut command = Command::new(SETPRIV_PROGRAM);
    command
        .args(["--pdeathsig", "KILL", "--"])
        .arg(UNSHARE_PROGRAM)
        .arg("--kill-child")
        .arg("--user")
        .arg("--map-root-user")
        .arg("--mount")
        .arg("--pid")
        .arg("--fork")
        .arg("--uts")
        .arg("--ipc")
        .arg("--net")
        .arg("--")
        .arg(self_exe)
        .args(enter_arguments);
    command
}
