use crate::error::RunError;
use sandbox_types::VirtualPath;
use std::ffi::OsString;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

/// How a host directory is exposed inside the new root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MountKind {
    /// Writable bind mount, remounted `nosuid` and `nodev`. A bound device node keeps device
    /// access, because `nodev` would make it unusable. It is also `noexec` when the plan asks
    /// for [`PlanBuilder::noexec_writable`].
    ReadWrite,
    /// Bind mount remounted read-only.
    ReadOnly,
}

/// One host directory bound into the new root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mount {
    /// Host directory, resolved by the operator and never accepted from the guest.
    pub source: PathBuf,
    /// Virtual path inside the new root where the directory appears.
    pub target: VirtualPath,
    /// Read-only or read-write.
    pub kind: MountKind,
}

/// An empty in-memory directory inside the new root, holding at most `max_bytes` of file data.
///
/// The kernel enforces the limit, so a guest that writes past it gets `ENOSPC`. Nothing is
/// written to the host. The mount is `noexec`, `nosuid`, and `nodev`, so the guest cannot run a
/// program it writes there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tmpfs {
    /// Virtual path inside the new root where the tmpfs appears.
    pub target: VirtualPath,
    /// Maximum number of bytes of file data the tmpfs may hold.
    pub max_bytes: NonZeroU64,
}

/// Which processes the guest may create. Threads are allowed under either policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProcessPolicy {
    /// The guest may not create a process. Fork, vfork, and clone without thread flags fail.
    #[default]
    Denied,
    /// The guest may fork, and the kernel caps its tasks at the limit. Threads count toward the
    /// limit. Creating a namespace stays denied.
    Limited(NonZeroU64),
}

/// A helper process started inside the sandbox before the guest. Its stdin stays open until the
/// guest exits, and its stdout must start with the readiness line [`crate::HELPER_READY`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Helper {
    program: PathBuf,
    arguments: Vec<OsString>,
}

impl Helper {
    /// Returns the absolute program path started inside the sandbox.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Returns the arguments passed to the helper.
    #[must_use]
    pub fn arguments(&self) -> &[OsString] {
        &self.arguments
    }
}

/// A validated description of the sandbox root, produced before any namespace is created.
///
/// Hidden paths are not stored: a path is hidden by never mounting anything at or above it, so
/// the new root contains only the directories listed here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    mounts: Vec<Mount>,
    tmpfs: Vec<Tmpfs>,
    max_open_files: Option<NonZeroU64>,
    max_cpu_seconds: Option<NonZeroU64>,
    max_address_space: Option<NonZeroU64>,
    max_file_size: Option<NonZeroU64>,
    processes: ProcessPolicy,
    loopback: bool,
    noexec_writable: bool,
    helpers: Vec<Helper>,
}

impl Plan {
    /// Returns the mounts in the order they are applied.
    #[must_use]
    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// Returns the tmpfs mounts in the order they are applied.
    #[must_use]
    pub fn tmpfs(&self) -> &[Tmpfs] {
        &self.tmpfs
    }

    /// Returns the configured maximum number of open file descriptors inherited by the guest.
    #[must_use]
    pub const fn max_open_files(&self) -> Option<NonZeroU64> {
        self.max_open_files
    }

    /// Returns the configured CPU-time limit of each guest process, in seconds.
    #[must_use]
    pub const fn max_cpu_seconds(&self) -> Option<NonZeroU64> {
        self.max_cpu_seconds
    }

    /// Returns the configured address-space limit of each guest process, in bytes.
    #[must_use]
    pub const fn max_address_space(&self) -> Option<NonZeroU64> {
        self.max_address_space
    }

    /// Returns the configured size limit of each file a guest process writes, in bytes.
    #[must_use]
    pub const fn max_file_size(&self) -> Option<NonZeroU64> {
        self.max_file_size
    }

    /// Returns the process policy the guest runs under.
    #[must_use]
    pub const fn processes(&self) -> ProcessPolicy {
        self.processes
    }

    /// Whether loopback is brought up in the new network namespace.
    #[must_use]
    pub const fn loopback(&self) -> bool {
        self.loopback
    }

    /// Whether writable binds are mounted `noexec`.
    #[must_use]
    pub const fn noexec_writable(&self) -> bool {
        self.noexec_writable
    }

    /// Returns the helpers that are started before the guest.
    #[must_use]
    pub fn helpers(&self) -> &[Helper] {
        &self.helpers
    }
}

/// Collects mount directives and checks them before a [`Plan`] is built.
#[derive(Debug, Default)]
pub struct PlanBuilder {
    mounts: Vec<Mount>,
    tmpfs: Vec<Tmpfs>,
    max_open_files: Option<NonZeroU64>,
    max_cpu_seconds: Option<NonZeroU64>,
    max_address_space: Option<NonZeroU64>,
    max_file_size: Option<NonZeroU64>,
    processes: ProcessPolicy,
    loopback: bool,
    noexec_writable: bool,
    helpers: Vec<Helper>,
}

impl PlanBuilder {
    /// Starts an empty plan. The new root contains nothing until a directive adds it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a writable bind of `source` at virtual `target`.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::InvalidTarget`] when `target` is not a valid virtual path, and
    /// [`RunError::ConflictingTarget`] when `target` is the root.
    pub fn bind(
        &mut self,
        source: impl Into<PathBuf>,
        target: &str,
    ) -> Result<&mut Self, RunError> {
        self.add(source.into(), target, MountKind::ReadWrite)
    }

    /// Limits the guest's inherited soft and hard `RLIMIT_NOFILE` values.
    ///
    /// The Linux backend applies this limit before starting the guest. Other platform backends
    /// refuse to launch rather than silently weakening the policy.
    pub fn max_open_files(&mut self, limit: NonZeroU64) -> &mut Self {
        self.max_open_files = Some(limit);
        self
    }

    /// Limits the CPU time of each guest process to `seconds`, with equal soft and hard
    /// `RLIMIT_CPU` values.
    ///
    /// The limit is per process, not per process tree: every child the guest starts gets its own
    /// budget. The kernel kills a process that reaches the limit with `SIGKILL`. Helpers do not
    /// inherit it. [`Self::build`] rejects `u64::MAX`, which Linux treats as unlimited.
    pub fn max_cpu_seconds(&mut self, seconds: NonZeroU64) -> &mut Self {
        self.max_cpu_seconds = Some(seconds);
        self
    }

    /// Limits the virtual address space of each guest process to `bytes`, with equal soft and
    /// hard `RLIMIT_AS` values.
    ///
    /// The limit is per process, not per process tree. An allocation or mapping past it fails
    /// with `ENOMEM`. It counts reserved address space, not resident memory, so runtimes that
    /// reserve large ranges up front may fail to start under a small limit. Helpers do not
    /// inherit it. The launcher also inherits this limit before spawning the guest, so a very
    /// small value can prevent launch. [`Self::build`] rejects `u64::MAX` (unlimited on Linux).
    pub fn max_address_space(&mut self, bytes: NonZeroU64) -> &mut Self {
        self.max_address_space = Some(bytes);
        self
    }

    /// Limits the size of each file a guest process writes to `bytes`, with equal soft and hard
    /// `RLIMIT_FSIZE` values.
    ///
    /// A write past the limit raises `SIGXFSZ`, or fails with `EFBIG` when the process ignores
    /// that signal. The limit applies to each file separately, so it does not bound the total
    /// disk use of a writable tree. Helpers do not inherit it. [`Self::build`] rejects `u64::MAX`,
    /// which Linux treats as unlimited.
    pub fn max_file_size(&mut self, bytes: NonZeroU64) -> &mut Self {
        self.max_file_size = Some(bytes);
        self
    }

    /// Lets the guest create processes, up to `limit` tasks in total. Threads count toward the
    /// limit. Creating a namespace stays denied.
    ///
    /// The Linux backend sets `RLIMIT_NPROC` for the guest's user namespace, which the kernel
    /// enforces against that namespace's tasks only. Without this call the guest creates no
    /// processes.
    pub fn max_processes(&mut self, limit: NonZeroU64) -> &mut Self {
        self.processes = ProcessPolicy::Limited(limit);
        self
    }

    /// Brings up the `lo` interface in the new network namespace before the guest starts.
    ///
    /// The interface is down by default; enabling it permits only network communication through
    /// loopback. It does not grant the guest host-network access.
    pub fn loopback(&mut self) -> &mut Self {
        self.loopback = true;
        self
    }

    /// Mounts every writable bind `noexec`, so the guest cannot run a program it wrote there or
    /// found there. Tmpfs mounts are always `noexec`.
    ///
    /// Off by default, because building and then running a program inside a writable project
    /// needs exec. A guest can still run an interpreter from a read-only tree on a script it
    /// wrote, so this narrows native code execution only.
    pub fn noexec_writable(&mut self) -> &mut Self {
        self.noexec_writable = true;
        self
    }

    /// Adds a helper program that starts inside the new root before the guest.
    ///
    /// The helper must print `ready\\n` to stdout once it is ready. Its stdin remains open for the
    /// guest's lifetime and is closed when the guest exits.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::RelativeHelper`] when `program` is not absolute.
    pub fn helper(
        &mut self,
        program: impl Into<PathBuf>,
        arguments: impl IntoIterator<Item = OsString>,
    ) -> Result<&mut Self, RunError> {
        let program = program.into();
        if !program.is_absolute() {
            return Err(RunError::RelativeHelper { program });
        }
        self.helpers.push(Helper {
            program,
            arguments: arguments.into_iter().collect(),
        });
        Ok(self)
    }

    /// Adds a read-only bind of `source` at virtual `target`.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::InvalidTarget`] when `target` is not a valid virtual path, and
    /// [`RunError::ConflictingTarget`] when `target` is the root.
    pub fn read_only_bind(
        &mut self,
        source: impl Into<PathBuf>,
        target: &str,
    ) -> Result<&mut Self, RunError> {
        self.add(source.into(), target, MountKind::ReadOnly)
    }

    /// Adds an empty tmpfs at virtual `target` that holds at most `max_bytes` of file data.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::InvalidTarget`] when `target` is not a valid virtual path, and
    /// [`RunError::ConflictingTarget`] when `target` is the root.
    pub fn tmpfs(&mut self, target: &str, max_bytes: NonZeroU64) -> Result<&mut Self, RunError> {
        let target = parse_target(target)?;
        self.tmpfs.push(Tmpfs { target, max_bytes });
        Ok(self)
    }

    /// Validates the collected directives and returns the plan.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::ConflictingTarget`] if a mount or tmpfs target is equal to, or nested
    /// in, another target. The inner mount would be shadowed or would reach into the outer tree.
    /// Returns [`RunError::InfiniteResourceLimit`] if a CPU-time, address-space, or file-size limit
    /// is `u64::MAX`, which Linux interprets as unlimited rather than a finite cap.
    pub fn build(self) -> Result<Plan, RunError> {
        for (resource, limit) in [
            ("RLIMIT_CPU", self.max_cpu_seconds),
            ("RLIMIT_AS", self.max_address_space),
            ("RLIMIT_FSIZE", self.max_file_size),
        ] {
            if limit.is_some_and(|value| value.get() == u64::MAX) {
                return Err(RunError::InfiniteResourceLimit { resource });
            }
        }
        let targets: Vec<&VirtualPath> = self
            .mounts
            .iter()
            .map(|mount| &mount.target)
            .chain(self.tmpfs.iter().map(|tmpfs| &tmpfs.target))
            .collect();
        for (index, target) in targets.iter().enumerate() {
            for other in &targets[..index] {
                if target.starts_with(other) || other.starts_with(target) {
                    return Err(RunError::ConflictingTarget {
                        target: target.components().join("/"),
                    });
                }
            }
        }
        Ok(Plan {
            mounts: self.mounts,
            tmpfs: self.tmpfs,
            max_open_files: self.max_open_files,
            max_cpu_seconds: self.max_cpu_seconds,
            max_address_space: self.max_address_space,
            max_file_size: self.max_file_size,
            processes: self.processes,
            loopback: self.loopback,
            noexec_writable: self.noexec_writable,
            helpers: self.helpers,
        })
    }

    fn add(
        &mut self,
        source: PathBuf,
        target: &str,
        kind: MountKind,
    ) -> Result<&mut Self, RunError> {
        let target = parse_target(target)?;
        self.mounts.push(Mount {
            source,
            target,
            kind,
        });
        Ok(self)
    }
}

/// Parses a mount target. The root is rejected because the new root itself is never a mount.
fn parse_target(target: &str) -> Result<VirtualPath, RunError> {
    let parsed = VirtualPath::parse(target).map_err(|source| RunError::InvalidTarget {
        path: target.to_owned(),
        source,
    })?;
    if parsed.is_root() {
        return Err(RunError::ConflictingTarget {
            target: target.to_owned(),
        });
    }
    Ok(parsed)
}
