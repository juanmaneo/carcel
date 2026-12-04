//! Resource quotas and network/timing policy enforced between the permission layer and the PAL.

mod policy;

pub use policy::{
    ClockPolicy, Hostname, HostnameError, HostnamePolicy, NetworkPolicy, PolicyError, SleepPolicy,
    WallClock,
};

use sandbox_types::lock_unpoisoned;
use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Configured ceilings for one sandbox.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Maximum number of file handles open at the same time.
    pub max_open_handles: usize,
    /// Maximum number of socket connections open at the same time.
    pub max_sockets: usize,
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
            max_sockets: 64,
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
    /// Every socket slot is in use.
    #[error("socket quota exceeded")]
    Sockets,
    /// The file would grow past the per-file size limit.
    #[error("file size quota exceeded")]
    FileSize,
    /// The write budget cannot hold the requested bytes.
    #[error("write quota exceeded")]
    Written,
    /// The PAL reported more bytes accepted than the write reserved.
    #[error("write reported {accepted} bytes accepted for a {requested}-byte reservation")]
    Overreport {
        /// Bytes reserved for the write.
        requested: u64,
        /// Bytes the PAL reported as accepted.
        accepted: u64,
    },
}

impl From<QuotaError> for io::Error {
    fn from(error: QuotaError) -> Self {
        // `io::ErrorKind` has no stable quota variant, so the kind is the closest stable match and
        // callers that need the exact violation downcast the source to `QuotaError`.
        let kind = match error {
            QuotaError::Operations | QuotaError::OpenHandles | QuotaError::Sockets => {
                io::ErrorKind::Other
            }
            QuotaError::FileSize => io::ErrorKind::FileTooLarge,
            QuotaError::Written => io::ErrorKind::StorageFull,
            QuotaError::Overreport { .. } => io::ErrorKind::InvalidData,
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
    sockets: AtomicUsize,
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

    /// Reserves one socket slot. The slot is released when the returned permit is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::Sockets`] when `limits.max_sockets` sockets are already open.
    pub fn acquire_socket(&self, limits: &Limits) -> Result<SocketPermit, QuotaError> {
        let old = self.0.sockets.fetch_add(1, Ordering::AcqRel);
        if old >= limits.max_sockets {
            self.0.sockets.fetch_sub(1, Ordering::AcqRel);
            return Err(QuotaError::Sockets);
        }
        Ok(SocketPermit(self.0.clone()))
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

    /// Reserves `requested` bytes of the lifetime write budget for one write. The budget stays
    /// locked until the reservation is committed or dropped, so concurrent writes cannot both pass
    /// the check. Dropping a reservation without committing it charges nothing.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::Written`] when `requested` exceeds the bytes left under
    /// `limits.max_bytes_written`.
    pub fn reserve_write(
        &self,
        requested: u64,
        limits: &Limits,
    ) -> Result<WriteReservation<'_>, QuotaError> {
        let written = lock_unpoisoned(&self.0.written);
        // `limits` is passed per call, so it may now be smaller than the total already charged.
        // That leaves no budget rather than underflowing.
        let remaining = limits.max_bytes_written.saturating_sub(*written);
        if requested > remaining {
            return Err(QuotaError::Written);
        }
        Ok(WriteReservation { written, requested })
    }
}

/// Write budget held by [`Quota::reserve_write`]. Only [`WriteReservation::commit`] charges it.
#[derive(Debug)]
pub struct WriteReservation<'a> {
    written: MutexGuard<'a, u64>,
    requested: u64,
}

impl WriteReservation<'_> {
    /// Charges the bytes the PAL accepted. Bytes that were reserved but not accepted stay uncharged.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaError::Overreport`] when `accepted` exceeds the reserved byte count. Nothing
    /// is charged then.
    pub fn commit(mut self, accepted: u64) -> Result<(), QuotaError> {
        if accepted > self.requested {
            return Err(QuotaError::Overreport {
                requested: self.requested,
                accepted,
            });
        }
        // Cannot saturate: `accepted <= requested <= limit - total`, so the sum stays within the limit.
        *self.written = self.written.saturating_add(accepted);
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

/// Socket slot reserved by [`Quota::acquire_socket`]. Dropping it releases the slot.
#[derive(Debug)]
pub struct SocketPermit(Arc<QuotaInner>);

impl Drop for SocketPermit {
    fn drop(&mut self) {
        self.0.sockets.fetch_sub(1, Ordering::AcqRel);
    }
}
