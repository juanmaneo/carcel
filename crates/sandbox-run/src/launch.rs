use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

/// Program that creates the namespaces. Namespace creation needs `unshare(2)` with
/// `CLONE_NEWUSER` and a uid map, which the launcher reaches through util-linux `unshare`
/// instead of calling `unshare(2)` directly, so this crate stays free of `unsafe`.
pub const UNSHARE_PROGRAM: &str = "unshare";

/// Builds the command that runs `enter_arguments` under fresh user, mount, PID, UTS, IPC, and
/// network namespaces. The child runs as root inside the user namespace, mapped to the caller's
/// real uid outside it.
///
/// `self_exe` is the carcel binary that performs the in-namespace setup. The network namespace
/// is created empty, so the guest has no interfaces and no route to the host network.
#[must_use]
pub fn launch_command(self_exe: &Path, enter_arguments: &[OsString]) -> Command {
    let mut command = Command::new(UNSHARE_PROGRAM);
    command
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
