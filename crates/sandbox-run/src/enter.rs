use crate::error::RunError;
use crate::plan::{Mount, MountKind, Plan};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount_bind, mount_bind_recursive,
    mount_change, mount_remount, unmount,
};
use rustix::process::{chdir, pivot_root};
use std::fs;
use std::io;
use std::path::Path;

/// Directory inside the new root that receives the host root during `pivot_root`. It is
/// detached and removed, so the guest cannot reach the host tree through it.
const OLD_ROOT: &str = ".carcel-old-root";

/// Builds the planned root under `new_root` and switches the process into it.
///
/// Must run in fresh user and mount namespaces. `new_root` is an existing directory owned by
/// the caller. Mount targets are created beneath it. On success the process is in `/` of the
/// new root, and the host root has been detached.
///
/// # Errors
///
/// Returns [`RunError::Syscall`] for the first mount, pivot, or unmount that fails. A failure
/// after `pivot_root` leaves the process in a partially built root, so the caller must exit.
pub fn enter_namespace(plan: &Plan, new_root: &Path) -> Result<(), RunError> {
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
    .map_err(|source| syscall("make the mount tree private", source))?;
    for mount in plan.mounts() {
        bind_mount(mount, new_root)?;
    }
    let old_root = new_root.join(OLD_ROOT);
    fs::create_dir_all(&old_root)
        .map_err(|source| syscall("create the old-root mount point", source))?;
    // Recursive, because a plain bind does not carry the mounts made above onto the root,
    // so the guest would otherwise see empty mount points.
    mount_bind_recursive(new_root, new_root)
        .map_err(|source| syscall("bind the new root onto itself", source))?;
    chdir(new_root).map_err(|source| syscall("chdir to the new root", source))?;
    pivot_root(".", OLD_ROOT).map_err(|source| syscall("pivot into the new root", source))?;
    unmount(format!("/{OLD_ROOT}"), UnmountFlags::DETACH)
        .map_err(|source| syscall("detach the host root", source))?;
    fs::remove_dir(format!("/{OLD_ROOT}"))
        .map_err(|source| syscall("remove the detached host root mount point", source))?;
    chdir("/").map_err(|source| syscall("chdir to the new root", source))
}

fn bind_mount(mount: &Mount, new_root: &Path) -> Result<(), RunError> {
    let target = new_root.join(mount.target.components().join("/"));
    fs::create_dir_all(&target).map_err(|source| syscall("create a mount point", source))?;
    mount_bind(&mount.source, &target)
        .map_err(|source| syscall("bind a host directory", source))?;
    if mount.kind == MountKind::ReadOnly {
        mount_remount(&target, MountFlags::BIND | MountFlags::RDONLY, "")
            .map_err(|source| syscall("remount a bind read-only", source))?;
    }
    Ok(())
}

fn syscall(context: &'static str, source: impl Into<io::Error>) -> RunError {
    RunError::Syscall {
        context,
        source: source.into(),
    }
}
