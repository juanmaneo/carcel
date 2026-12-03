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
