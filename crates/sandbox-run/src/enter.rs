use crate::error::RunError;
use crate::plan::{Helper, Mount, MountKind, Plan, ProcessPolicy, Tmpfs};
use rustix::fs::{CWD, StatVfsMountFlags, statvfs};
use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MountFlags, MountPropagationFlags, MoveMountFlags,
    UnmountFlags, fsconfig_create, fsconfig_set_string, fsmount, fsopen, mount_bind,
    mount_bind_recursive, mount_change, mount_remount, move_mount, unmount,
};
use rustix::process::{Resource, Rlimit, chdir, pivot_root, setrlimit};
use sandbox_hal::Syscall;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, PipeReader, PipeWriter, Read};
use std::num::{NonZeroU16, NonZeroU64};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

/// Directory inside the new root that receives the host root during `pivot_root`. It is
/// detached and removed, so the guest cannot reach the host tree through it.
const OLD_ROOT: &str = ".carcel-old-root";

/// `EPERM` on every Linux architecture. A denied guest call fails with "Operation not permitted".
const EPERM: NonZeroU16 = NonZeroU16::MIN;

/// System calls the guest cannot make. `close_range` and `prctl` are left out on purpose: the
/// guest runtime uses them for ordinary descriptor and process setup, and a filter can only
/// narrow what is allowed, so they cannot widen the guest's reach. `pidfd_open`, `pidfd_getfd`,
/// and `kcmp` reach other processes without a `ptrace` call, so they are denied alongside
/// `ptrace`. Without that denial, `pidfd_getfd` could copy the helper pipes out of PID 1.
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
    Syscall::PidfdOpen,
    Syscall::PidfdGetfd,
    Syscall::Kcmp,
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
/// under the guest policy. The policy denies [`GUEST_DENIED`] with `EPERM`, denies the `TIOCSTI`
/// terminal-injection ioctl, and applies the plan's [`ProcessPolicy`]. `clone3` is denied with
/// `ENOSYS` to let glibc fall back to `clone`; thread clones are allowed unless they request
/// namespace flags. In-place `execve` and `execveat` remain allowed, so the guest may replace its
/// image with another executable in its filesystem view.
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
        .and_then(|()| {
            if plan.loopback() {
                checked(
                    "bring up the loopback interface",
                    sandbox_hal::bring_up_loopback(),
                )
            } else {
                Ok(())
            }
        })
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
            checked(
                "install the guest ioctl policy",
                sandbox_hal::deny_ioctl(sandbox_hal::TIOCSTI, EPERM),
            )
        })
        .and_then(|()| apply_process_policy(plan, &mut guest))
        .and_then(|()| {
            let helpers = start_helpers(plan.helpers())?;
            // On failure the started helpers are dropped, which stops them.
            apply_guest_resource_limits(plan)?;
            let guest_status = guest
                .status()
                .map_err(|source| RunError::GuestStart { source });
            let helper_status = finish_helpers(helpers);
            match (guest_status, helper_status) {
                (Ok(status), Ok(())) => Ok(status),
                (Err(guest_error), Ok(())) => Err(guest_error),
                (Ok(_), Err(helper_error)) => Err(helper_error),
                (Err(guest_error), Err(helper_error)) => Err(RunError::GuestAndHelper {
                    guest: Box::new(guest_error),
                    helper: Box::new(helper_error),
                }),
            }
        })
}

/// Builds the planned root under `new_root` and switches the process into it.
///
/// Must run in fresh user and mount namespaces. `new_root` is an existing directory owned by
/// the caller. Mount targets are created beneath it. On success the process is in `/` of the
/// new root, the host root has been detached, and the new root itself is read-only.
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
    .and_then(|()| tmpfs_mounts(plan, new_root))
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
    // Remounted only after the old root is removed, because removing a directory needs a
    // writable root. Without this, the guest could write into the host staging directory that
    // backs the new root.
    .and_then(|()| {
        checked(
            "make the new root read-only",
            remount_read_only(Path::new("/")),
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

/// Sets the plan's CPU-time, address-space, and file-size limits, with hard limits equal to soft
/// limits so the guest cannot raise them. They are set after the helpers start, so helpers do not
/// inherit them, and before the guest is spawned, so it does. This process is bound by them too,
/// but afterwards it only spawns and waits for the guest and stops the helpers, which needs little
/// CPU time, memory, or file output. An address-space limit below what this process already maps
/// can make the spawn fail or abort this process; either way the guest never runs without it.
fn apply_guest_resource_limits(plan: &Plan) -> Result<(), RunError> {
    [
        (Resource::Cpu, plan.max_cpu_seconds()),
        (Resource::As, plan.max_address_space()),
        (Resource::Fsize, plan.max_file_size()),
    ]
    .into_iter()
    .filter_map(|(resource, limit)| limit.map(|value| (resource, value.get())))
    .try_for_each(|(resource, value)| {
        checked(
            "set a guest resource limit",
            setrlimit(
                resource,
                Rlimit {
                    current: Some(value),
                    maximum: Some(value),
                },
            )
            .map_err(io::Error::from),
        )
    })
}

/// Limits the guest's process count and then restricts it from creating namespaces. The limit is
/// set before the child is spawned so that it counts the guest; the restriction is installed
/// only in the child, which is what lets the launcher spawn it.
fn apply_process_policy(plan: &Plan, guest: &mut Command) -> Result<(), RunError> {
    match plan.processes() {
        ProcessPolicy::Denied => {
            sandbox_hal::deny_child_process_creation(guest, EPERM);
            Ok(())
        }
        ProcessPolicy::Limited(limit) => checked(
            "set the guest process limit",
            setrlimit(
                Resource::Nproc,
                Rlimit {
                    current: Some(limit.get()),
                    maximum: Some(limit.get()),
                },
            )
            .map_err(io::Error::from),
        )
        .map(|()| sandbox_hal::deny_namespace_creation(guest, EPERM)),
    }
}

/// A started helper. The pipe reader stays alive until the child exits, even after its readiness
/// line is consumed, so later writes by the helper do not receive `EPIPE`.
struct RunningHelper {
    program: PathBuf,
    child: Child,
    stdin: Option<PipeWriter>,
    _stdout: PipeReader,
    finished: bool,
}

impl Drop for RunningHelper {
    fn drop(&mut self) {
        if !self.finished {
            // Best-effort cleanup: a failed readiness check or guest launch must not orphan helpers.
            drop(self.child.kill());
            drop(self.child.wait());
        }
    }
}

fn start_helpers(helpers: &[Helper]) -> Result<Vec<RunningHelper>, RunError> {
    let mut running = Vec::new();
    for helper in helpers {
        running.push(start_helper(helper)?);
    }
    Ok(running)
}

fn start_helper(helper: &Helper) -> Result<RunningHelper, RunError> {
    let program = helper.program().to_path_buf();
    let (helper_stdin, stdin) = helper_start(&program, io::pipe())?;
    let (stdout, helper_stdout) = helper_start(&program, io::pipe())?;
    let mut command = Command::new(&program);
    command
        .args(helper.arguments())
        .stdin(Stdio::from(helper_stdin))
        .stdout(Stdio::from(helper_stdout));
    let child = helper_start(&program, command.spawn())?;
    drop(command);
    let mut running = RunningHelper {
        program: program.clone(),
        child,
        stdin: Some(stdin),
        _stdout: stdout,
        finished: false,
    };
    helper_start(&program, read_helper_ready(&mut running._stdout)).and_then(|ready| {
        if ready {
            Ok(running)
        } else {
            Err(RunError::HelperNotReady { program })
        }
    })
}

fn read_helper_ready(stdout: &mut PipeReader) -> io::Result<bool> {
    // The cap ends the read for a helper that streams output without a newline, so the launcher
    // never buffers unbounded output while it waits for readiness.
    const MAX_READY_BYTES: u64 = 64;
    let mut line = Vec::new();
    BufReader::new(stdout.take(MAX_READY_BYTES))
        .read_until(b'\n', &mut line)
        .map(|_| line == crate::HELPER_READY.as_bytes())
}

fn helper_start<T>(program: &Path, result: io::Result<T>) -> Result<T, RunError> {
    result.map_err(|source| RunError::HelperStart {
        program: program.to_path_buf(),
        source,
    })
}

fn finish_helpers(mut helpers: Vec<RunningHelper>) -> Result<(), RunError> {
    for helper in &mut helpers {
        drop(helper.stdin.take());
    }
    for mut helper in helpers {
        let status = checked("wait for helper", helper.child.wait())?;
        helper.finished = true;
        if !status.success() {
            return Err(RunError::HelperFailed {
                program: helper.program.clone(),
                status,
            });
        }
    }
    Ok(())
}

fn bind_mounts(plan: &Plan, new_root: &Path) -> Result<(), RunError> {
    let writable_flags = if plan.noexec_writable() {
        MountFlags::NOSUID | MountFlags::NOEXEC
    } else {
        MountFlags::NOSUID
    };
    plan.mounts()
        .iter()
        .try_for_each(|mount| bind_mount(mount, new_root, writable_flags))
}

fn bind_mount(mount: &Mount, new_root: &Path, writable_flags: MountFlags) -> Result<(), RunError> {
    let target = new_root.join(mount.target.components().join("/"));
    // The source is checked first, so a missing source is reported under the bind step. The
    // mount point must match the source's kind, because a file cannot be bound onto a directory.
    checked("bind a host directory", fs::metadata(&mount.source))
        .and_then(|metadata| {
            checked(
                "create a mount point",
                create_mount_point(&target, metadata.is_dir()),
            )
            .map(|()| metadata.file_type())
        })
        .and_then(|file_type| {
            checked(
                "bind a host directory",
                mount_bind(&mount.source, &target).map_err(io::Error::from),
            )
            .map(|()| file_type)
        })
        .and_then(|file_type| match mount.kind {
            // A device node bound on purpose, such as `/dev/null`, must stay usable, and `nodev`
            // would make opening it fail. A bound directory gets `nodev`, so a device node
            // inside it cannot be opened.
            MountKind::ReadWrite if file_type.is_char_device() || file_type.is_block_device() => {
                checked("restrict a writable bind", remount(&target, writable_flags))
            }
            MountKind::ReadWrite => checked(
                "restrict a writable bind",
                remount(&target, writable_flags | MountFlags::NODEV),
            ),
            MountKind::ReadOnly => checked("remount a bind read-only", remount_read_only(&target)),
        })
}

fn remount_read_only(target: &Path) -> io::Result<()> {
    remount(target, MountFlags::RDONLY)
}

/// Remounts the bind at `target` with `flags` added and repeats the flags that the kernel locked
/// on it. A mount copied into a user namespace keeps its read-only, nosuid, nodev, noexec, and
/// access-time settings locked, and a remount that omits a locked flag fails with `EPERM`. The
/// flags are read back with `statvfs`, so the remount clears none of them.
fn remount(target: &Path, flags: MountFlags) -> io::Result<()> {
    statvfs(target).map_err(io::Error::from).and_then(|stat| {
        let mut all_flags = MountFlags::BIND | flags;
        all_flags.insert(locked_flags(stat.f_flag));
        mount_remount(target, all_flags, "").map_err(io::Error::from)
    })
}

/// Maps the mount flags that `statvfs` reports to the matching `mount(2)` flags.
fn locked_flags(reported: StatVfsMountFlags) -> MountFlags {
    const LOCKED: [(StatVfsMountFlags, MountFlags); 7] = [
        (StatVfsMountFlags::RDONLY, MountFlags::RDONLY),
        (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
        (StatVfsMountFlags::NODEV, MountFlags::NODEV),
        (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
        (StatVfsMountFlags::NOATIME, MountFlags::NOATIME),
        (StatVfsMountFlags::NODIRATIME, MountFlags::NODIRATIME),
        (StatVfsMountFlags::RELATIME, MountFlags::RELATIME),
    ];
    LOCKED
        .iter()
        .filter(|(reported_flag, _)| reported.contains(*reported_flag))
        .fold(MountFlags::empty(), |flags, (_, flag)| flags | *flag)
}

/// Creates the empty directory or regular file that a bind mount attaches to. A file target
/// gets its parent directories first.
fn create_mount_point(target: &Path, is_dir: bool) -> io::Result<()> {
    if is_dir {
        return fs::create_dir_all(target);
    }
    target
        .parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(target)
                .map(drop)
        })
}

fn tmpfs_mounts(plan: &Plan, new_root: &Path) -> Result<(), RunError> {
    plan.tmpfs()
        .iter()
        .try_for_each(|tmpfs| mount_tmpfs(tmpfs, new_root))
}

fn mount_tmpfs(tmpfs: &Tmpfs, new_root: &Path) -> Result<(), RunError> {
    let target = new_root.join(tmpfs.target.components().join("/"));
    checked("create a mount point", fs::create_dir_all(&target)).and_then(|()| {
        checked(
            "mount a size-limited tmpfs",
            attach_tmpfs(&target, tmpfs.max_bytes),
        )
    })
}

/// One tmpfs inode per 4 KiB of size. tmpfs counts every file and directory as an inode, so the
/// byte cap alone does not bound how many empty files a guest can create.
const TMPFS_BYTES_PER_INODE: u64 = 4096;
/// The smallest inode limit. tmpfs reads `nr_inodes=0` as unlimited, so a small size must still
/// get inodes, and the root directory uses one of them.
const TMPFS_MIN_INODES: u64 = 16;

/// Mounts a tmpfs at `target` through the new mount API. The size and the inode limit are typed
/// filesystem options, which avoids building a comma-separated option string. The mount is
/// `nosuid` and `nodev`, so a set-user-id file or device node written to it has no effect, and
/// `noexec`, so the guest cannot drop a native program there and run it.
fn attach_tmpfs(target: &Path, max_bytes: NonZeroU64) -> io::Result<()> {
    let max_inodes = (max_bytes.get() / TMPFS_BYTES_PER_INODE).max(TMPFS_MIN_INODES);
    fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC)
        .map_err(io::Error::from)
        .and_then(|filesystem| {
            fsconfig_set_string(&filesystem, "size", max_bytes.to_string())
                .and_then(|()| {
                    fsconfig_set_string(&filesystem, "nr_inodes", max_inodes.to_string())
                })
                .map_err(io::Error::from)
                .and_then(|()| fsconfig_create(&filesystem).map_err(io::Error::from))
                .and_then(|()| {
                    fsmount(
                        &filesystem,
                        FsMountFlags::FSMOUNT_CLOEXEC,
                        MountAttrFlags::MOUNT_ATTR_NOSUID
                            | MountAttrFlags::MOUNT_ATTR_NODEV
                            | MountAttrFlags::MOUNT_ATTR_NOEXEC,
                    )
                    .map_err(io::Error::from)
                })
        })
        .and_then(|mount| {
            move_mount(
                &mount,
                "",
                CWD,
                target,
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
            )
            .map_err(io::Error::from)
        })
}

/// Attaches the context of the step that failed. Every failing step of the namespace setup
/// goes through this one function, so its error branch is exercised by any failing step.
fn checked<T>(context: &'static str, result: io::Result<T>) -> Result<T, RunError> {
    result.map_err(|source| RunError::Syscall { context, source })
}
