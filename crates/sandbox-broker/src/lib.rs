//! In-process host broker: the only surface a guest transport may call.
//!
//! Guests name files by virtual path and by session-local [`HandleId`]; host paths and
//! descriptors never cross this boundary.

use sandbox_pal::Pal;
use sandbox_types::{OpenOptions, VirtualPath};
use sandbox_view::{Sandbox, SandboxFile};
use std::{collections::HashMap, io};

/// Largest payload accepted by a single read or write request.
pub const MAX_IO_BYTES: usize = 32 * 1024;

/// Session-local handle. IDs are issued once and never reused within a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct HandleId(u64);

impl HandleId {
    /// Builds an ID from its wire form; validity is checked on use.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the wire form.
    #[must_use]
    pub const fn as_raw(self) -> u64 {
        self.0
    }
}

/// Broker failure; the policy or PAL cause is preserved in [`BrokerError::Io`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BrokerError {
    /// The handle is unknown or already closed.
    #[error("invalid handle")]
    InvalidHandle,
    /// The session already holds the maximum number of open handles.
    #[error("handle table full")]
    TableFull,
    /// A request exceeded [`MAX_IO_BYTES`].
    #[error("request too large")]
    TooLarge,
    /// The session has issued every handle ID; the session must be replaced.
    #[error("handle id space exhausted")]
    IdsExhausted,
    /// Path, policy, quota, or PAL failure.
    #[error("sandbox operation failed")]
    Io(#[from] io::Error),
}

/// One guest session over a [`Sandbox`] with a bounded set of open handles.
pub struct Broker<P: Pal> {
    sandbox: Sandbox<P>,
    handles: HashMap<HandleId, SandboxFile<P::File>>,
    next_id: u64,
    max_handles: usize,
}

impl<P: Pal> Broker<P> {
    /// Creates a session allowing at most `max_handles` simultaneous handles.
    #[must_use]
    pub fn new(sandbox: Sandbox<P>, max_handles: usize) -> Self {
        Self {
            sandbox,
            handles: HashMap::new(),
            next_id: 0,
            max_handles,
        }
    }

    /// Opens a virtual path and returns a session-local handle.
    ///
    /// # Errors
    /// [`BrokerError::TableFull`] when the session is at its handle limit,
    /// [`BrokerError::IdsExhausted`] when no fresh ID remains, and path, policy,
    /// and PAL errors as [`BrokerError::Io`].
    pub fn open(&mut self, path: &str, options: OpenOptions) -> Result<HandleId, BrokerError> {
        if self.handles.len() >= self.max_handles {
            return Err(BrokerError::TableFull);
        }
        let id = HandleId(self.next_id);
        let next_id = self
            .next_id
            .checked_add(1)
            // coverage-unreachable: exhausting 2^64 IDs needs 2^64 successful opens in one session
            .ok_or(BrokerError::IdsExhausted)?;
        let file = self.sandbox.open(&VirtualPath::parse(path)?, options)?;
        self.next_id = next_id;
        self.handles.insert(id, file);
        Ok(id)
    }

    /// Reads up to `len` bytes.
    ///
    /// # Errors
    /// [`BrokerError::TooLarge`], [`BrokerError::InvalidHandle`], or [`BrokerError::Io`].
    pub fn read(&self, id: HandleId, len: usize) -> Result<Vec<u8>, BrokerError> {
        if len > MAX_IO_BYTES {
            return Err(BrokerError::TooLarge);
        }
        let file = self.handle(id)?;
        let mut buf = vec![0; len];
        let read = self.sandbox.read(file, &mut buf)?;
        buf.truncate(read);
        Ok(buf)
    }

    /// Writes `data`, returning the bytes accepted.
    ///
    /// # Errors
    /// [`BrokerError::TooLarge`], [`BrokerError::InvalidHandle`], or [`BrokerError::Io`].
    pub fn write(&self, id: HandleId, data: &[u8]) -> Result<usize, BrokerError> {
        if data.len() > MAX_IO_BYTES {
            return Err(BrokerError::TooLarge);
        }
        Ok(self.sandbox.write(self.handle(id)?, data)?)
    }

    /// Closes a handle, releasing its quota permit.
    ///
    /// # Errors
    /// [`BrokerError::InvalidHandle`] for unknown or already closed IDs.
    pub fn close(&mut self, id: HandleId) -> Result<(), BrokerError> {
        self.handles
            .remove(&id)
            .map(drop)
            .ok_or(BrokerError::InvalidHandle)
    }

    fn handle(&self, id: HandleId) -> Result<&SandboxFile<P::File>, BrokerError> {
        self.handles.get(&id).ok_or(BrokerError::InvalidHandle)
    }
}
