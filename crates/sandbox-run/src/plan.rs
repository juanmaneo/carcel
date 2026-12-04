use crate::error::RunError;
use sandbox_types::VirtualPath;
use std::num::NonZeroU64;
use std::path::PathBuf;

/// How a host directory is exposed inside the new root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MountKind {
    /// Writable bind mount.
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

/// A validated description of the sandbox root, produced before any namespace is created.
///
/// Hidden paths are not stored: a path is hidden by never mounting anything at or above it, so
/// the new root contains only the directories listed here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    mounts: Vec<Mount>,
    max_open_files: Option<NonZeroU64>,
}

impl Plan {
    /// Returns the mounts in the order they are applied.
    #[must_use]
    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// Returns the configured maximum number of open file descriptors inherited by the guest.
    #[must_use]
    pub const fn max_open_files(&self) -> Option<NonZeroU64> {
        self.max_open_files
    }
}

/// Collects mount directives and checks them before a [`Plan`] is built.
#[derive(Debug, Default)]
pub struct PlanBuilder {
    mounts: Vec<Mount>,
    max_open_files: Option<NonZeroU64>,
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

    /// Validates the collected directives and returns the plan.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::ConflictingTarget`] if a mount target is nested in another mount
    /// target, because the inner bind would be shadowed or would reach into the outer tree.
    pub fn build(self) -> Result<Plan, RunError> {
        for (index, mount) in self.mounts.iter().enumerate() {
            for other in &self.mounts[..index] {
                if mount.target.starts_with(&other.target)
                    || other.target.starts_with(&mount.target)
                {
                    return Err(RunError::ConflictingTarget {
                        target: mount.target.components().join("/"),
                    });
                }
            }
        }
        Ok(Plan {
            mounts: self.mounts,
            max_open_files: self.max_open_files,
        })
    }

    fn add(
        &mut self,
        source: PathBuf,
        target: &str,
        kind: MountKind,
    ) -> Result<&mut Self, RunError> {
        let parsed = VirtualPath::parse(target).map_err(|source| RunError::InvalidTarget {
            path: target.to_owned(),
            source,
        })?;
        if parsed.is_root() {
            return Err(RunError::ConflictingTarget {
                target: target.to_owned(),
            });
        }
        self.mounts.push(Mount {
            source,
            target: parsed,
            kind,
        });
        Ok(self)
    }
}
