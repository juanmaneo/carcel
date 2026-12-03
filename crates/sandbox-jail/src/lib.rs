//! Resource quotas and network/timing policy enforced between the permission layer and the PAL.

mod policy;

pub use policy::{NetworkPolicy, PolicyError, SleepPolicy};

use sandbox_types::lock_unpoisoned;
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Configured ceilings for one sandbox.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Maximum number of file handles open at the same time.
    pub max_open_handles: usize,
    /// Maximum size, in bytes, of any single file the sandbox may grow.
    pub max_file_size: u64,
    /// Maximum total bytes the sandbox may write over its lifetime.
    pub max_bytes_written: u64,
    /// Maximum number of operations the sandbox may start over its lifetime.
    pub max_operations: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_open_handles: 256,
            max_file_size: 16 * 1024 * 1024,
            max_bytes_written: 64 * 1024 * 1024,
            max_operations: 1_000_000,
        }
    }
}

/// A quota violation. Converts into an [`io::Error`] whose source is this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum QuotaError {
    /// The operation budget is spent.
    #[error("operation quota exceeded")]
    Operations,
    /// Every open-handle slot is in use.
    #[error("open handle quota exceeded")]
    OpenHandles,
    /// The file would grow past the per-file size limit.
    #[error("file size quota exceeded")]
    FileSize,
    /// The write budget cannot hold the requested bytes, including when the sum overflows.
    #[error("write quota exceeded")]
    Written,
}

impl From<QuotaError> for io::Error {
    fn from(error: QuotaError) -> Self {
        // `io::ErrorKind` has no stable quota variant, so the kind is the closest stable match and
        // callers that need the exact violation downcast the source to `QuotaError`.
        let kind = match error {
            QuotaError::Operations | QuotaError::OpenHandles => io::ErrorKind::Other,
            QuotaError::FileSize => io::ErrorKind::FileTooLarge,
            QuotaError::Written => io::ErrorKind::StorageFull,
        };
        io::Error::new(kind, error)
    }
}

/// Shared counters for one sandbox. Clones share the same counters.
#[derive(Clone, Debug, Default)]
pub struct Quota(Arc<QuotaInner>);

#[derive(Debug, Default)]
struct QuotaInner {
    open: AtomicUsize,
    operations: AtomicU64,
    written: Mutex<u64>,
}

impl Quota {
    /// Charges one operation against the lifetime operation budget.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::Operations`] once `limits.max_operations` operations have started.
    pub fn check_operation(&self, limits: &Limits) -> Result<(), QuotaError> {
        let started = self.0.operations.fetch_add(1, Ordering::Relaxed);
        if started >= limits.max_operations {
            Err(QuotaError::Operations)
        } else {
            Ok(())
        }
    }

    /// Reserves one open-handle slot. The slot is released when the returned permit is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::OpenHandles`] when `limits.max_open_handles` handles are already open.
    pub fn acquire_handle(&self, limits: &Limits) -> Result<HandlePermit, QuotaError> {
        let old = self.0.open.fetch_add(1, Ordering::AcqRel);
        if old >= limits.max_open_handles {
            self.0.open.fetch_sub(1, Ordering::AcqRel);
            return Err(QuotaError::OpenHandles);
        }
        Ok(HandlePermit(self.0.clone()))
    }

    /// Checks that a file of `size` bytes is within the per-file limit.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::FileSize`] when `size` exceeds `limits.max_file_size`.
    pub fn check_file_size(size: u64, limits: &Limits) -> Result<(), QuotaError> {
        if size > limits.max_file_size {
            Err(QuotaError::FileSize)
        } else {
            Ok(())
        }
    }

    /// Adds `bytes` to the lifetime write total. A rejected charge leaves the total unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::Written`] when the new total would exceed `limits.max_bytes_written`
    /// or would overflow `u64`.
    pub fn charge_written(&self, bytes: u64, limits: &Limits) -> Result<(), QuotaError> {
        let mut written = lock_unpoisoned(&self.0.written);
        let next = written
            .checked_add(bytes)
            .filter(|next| *next <= limits.max_bytes_written)
            .ok_or(QuotaError::Written)?;
        *written = next;
        Ok(())
    }
}

/// Open-handle slot reserved by [`Quota::acquire_handle`]. Dropping it releases the slot.
#[derive(Debug)]
pub struct HandlePermit(Arc<QuotaInner>);

impl Drop for HandlePermit {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}
