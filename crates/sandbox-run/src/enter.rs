use crate::error::RunError;
use crate::plan::{Mount, MountKind, Plan};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount_bind, mount_bind_recursive,
    mount_change, mount_remount, unmount,
};
use rustix::process::{Resource, Rlimit, chdir, pivot_root, setrlimit};
use sandbox_hal::Syscall;
use std::fs;
use std::io;
use std::num::NonZeroU16;
use std::path::Path;
use std::process::{Command, ExitStatus};

/// Directory inside the new root that receives the host root during `pivot_root`. It is
/// detached and removed, so the guest cannot reach the host tree through it.
const OLD_ROOT: &str = ".carcel-old-root";

/// `EPERM` on every Linux architecture. A denied guest call fails with "Operation not permitted".
const EPERM: NonZeroU16 = NonZeroU16::MIN;

/// System calls the guest cannot make. `close_range` and `prctl` are left out on purpose: the
/// guest runtime uses them for ordinary descriptor and process setup, and a filter can only
/// narrow what is allowed, so they cannot widen the guest's reach.
const GUEST_DENIED: &[Syscall] = &[
    Syscall::Mount,
    Syscall::Umount2,
    Syscall::PivotRoot,
    Syscall::Chroot,
    Syscall::MoveMount,
    Syscall::OpenTree,
    Syscall::MountSetattr,
    Syscall::Fsopen,
    Syscall::Fsconfig,
    Syscall::Fsmount,
    Syscall::Fspick,
    Syscall::OpenByHandleAt,
    Syscall::Unshare,
    Syscall::Setns,
    Syscall::Bpf,
    Syscall::PerfEventOpen,
    Syscall::Userfaultfd,
    Syscall::Ptrace,
    Syscall::ProcessVmReadv,
    Syscall::ProcessVmWritev,
    Syscall::Keyctl,
    Syscall::AddKey,
    Syscall::RequestKey,
    Syscall::KexecLoad,
    Syscall::KexecFileLoad,
    Syscall::InitModule,
    Syscall::FinitModule,
    Syscall::DeleteModule,
    Syscall::Reboot,
    Syscall::Syslog,
    Syscall::IoUringSetup,
    Syscall::IoUringEnter,
    Syscall::IoUringRegister,
    Syscall::Settimeofday,
    Syscall::ClockSettime,
    Syscall::ClockAdjtime,
    Syscall::Adjtimex,
    Syscall::Sethostname,
    Syscall::Setdomainname,
    Syscall::Acct,
    Syscall::Swapon,
    Syscall::Swapoff,
    Syscall::Quotactl,
];

/// Builds the planned root under `new_root`, switches the process into it, and runs `guest`
/// under the seccomp policy that denies [`GUEST_DENIED`] with `EPERM` and prevents the guest
/// from creating processes. `clone3` is denied with `ENOSYS` to let glibc fall back to `clone`;
/// thread clones are allowed unless they request namespace flags. In-place `execve` and
/// `execveat` remain allowed, so the guest may replace its image with another executable in its
/// filesystem view.
///
/// Must run in fresh user and mount namespaces, like [`enter_namespace`]. The policy is
/// installed after the namespace setup, because the setup itself needs the denied calls. The
/// process policy is installed in the guest child immediately before exec, so the launcher can
/// still spawn that child. The filters cannot be removed once installed.
///
/// # Errors
///
/// Returns [`RunError::Syscall`] for the first namespace step or policy step that fails, naming
/// it in its context. Returns [`RunError::GuestStart`] when `guest` cannot be started. A failure
/// after `pivot_root` leaves the process in a partially built root, so the caller must exit.
pub fn enter(plan: &Plan, new_root: &Path, mut guest: Command) -> Result<ExitStatus, RunError> {
    enter_namespace(plan, new_root)
        .and_then(|()| apply_open_file_limit(plan))
        .and_then(|()| {
            checked(
                "close inherited descriptors",
                sandbox_hal::close_inherited_descriptors(),
            )
        })
        .and_then(|()| {
            checked(
                "install the guest seccomp policy",
                sandbox_hal::deny_syscalls(GUEST_DENIED, EPERM),
            )
        })
        .and_then(|()| {
            sandbox_hal::deny_child_process_creation(&mut guest, EPERM);
            guest
                .status()
                .map_err(|source| RunError::GuestStart { source })
        })
}

/// Builds the planned root under `new_root` and switches the process into it.
///
/// Must run in fresh user and mount namespaces. `new_root` is an existing directory owned by
/// the caller. Mount targets are created beneath it. On success the process is in `/` of the
/// new root, and the host root has been detached.
///
/// # Errors
///
/// Returns [`RunError::Syscall`] for the first mount, pivot, or unmount that fails, naming the
/// step in its context. A failure after `pivot_root` leaves the process in a partially built
/// root, so the caller must exit.
pub fn enter_namespace(plan: &Plan, new_root: &Path) -> Result<(), RunError> {
    let old_root = new_root.join(OLD_ROOT);
    let detached = Path::new("/").join(OLD_ROOT);
    checked(
        "make the mount tree private",
        mount_change(
            "/",
            MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
        )
        .map_err(io::Error::from),
    )
    .and_then(|()| bind_mounts(plan, new_root))
    .and_then(|()| {
        checked(
            "create the old-root mount point",
            fs::create_dir_all(&old_root),
        )
    })
    // Recursive, because a plain bind does not carry the mounts made above onto the root,
    // so the guest would otherwise see empty mount points.
    .and_then(|()| {
        checked(
            "bind the new root onto itself",
            mount_bind_recursive(new_root, new_root).map_err(io::Error::from),
        )
    })
    .and_then(|()| {
        checked(
            "chdir to the new root",
            chdir(new_root).map_err(io::Error::from),
        )
    })
    .and_then(|()| {
        checked(
            "pivot into the new root",
            pivot_root(".", OLD_ROOT).map_err(io::Error::from),
        )
    })
    .and_then(|()| {
        checked(
            "detach the host root",
            unmount(&detached, UnmountFlags::DETACH).map_err(io::Error::from),
        )
    })
    .and_then(|()| {
        checked(
            "remove the detached host root mount point",
            fs::remove_dir(&detached),
        )
    })
}

fn apply_open_file_limit(plan: &Plan) -> Result<(), RunError> {
    if let Some(limit) = plan.max_open_files() {
        checked(
            "set the guest open-file limit",
            setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(limit.get()),
                    maximum: Some(limit.get()),
                },
            )
            .map_err(io::Error::from),
        )?;
    }
    Ok(())
}

fn bind_mounts(plan: &Plan, new_root: &Path) -> Result<(), RunError> {
    plan.mounts()
        .iter()
        .try_for_each(|mount| bind_mount(mount, new_root))
}

fn bind_mount(mount: &Mount, new_root: &Path) -> Result<(), RunError> {
    let target = new_root.join(mount.target.components().join("/"));
    checked("create a mount point", fs::create_dir_all(&target))
        .and_then(|()| {
            checked(
                "bind a host directory",
                mount_bind(&mount.source, &target).map_err(io::Error::from),
            )
        })
        .and_then(|()| match mount.kind {
            MountKind::ReadWrite => Ok(()),
            MountKind::ReadOnly => checked(
                "remount a bind read-only",
                mount_remount(&target, MountFlags::BIND | MountFlags::RDONLY, "")
                    .map_err(io::Error::from),
            ),
        })
}

/// Attaches the context of the step that failed. Every failing step of the namespace setup
/// goes through this one function, so its error branch is exercised by any failing step.
fn checked(context: &'static str, result: io::Result<()>) -> Result<(), RunError> {
    result.map_err(|source| RunError::Syscall { context, source })
}
