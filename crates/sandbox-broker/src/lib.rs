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

/// Session-local handle.
///
/// The wire form packs a slot number into the low 32 bits and that slot's generation into bits
/// 32 to 47. A slot's generation only advances, and a slot at its last generation is retired, so
/// no ID is issued twice within a session. Any `u64` that is not a live ID fails the lookup.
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

    fn new(slot: u32, generation: u16) -> Self {
        Self((u64::from(generation) << 32) | u64::from(slot))
    }
}

/// Broker failure; the policy or PAL cause is preserved in [`BrokerError::Io`].
#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    /// The handle is unknown or already closed.
    #[error("invalid handle")]
    InvalidHandle,
    /// The session already holds the maximum number of open handles, or no slot can be issued.
    #[error("handle table full")]
    TableFull,
    /// A request exceeded [`MAX_IO_BYTES`].
    #[error("request too large")]
    TooLarge,
    /// Path, policy, quota, or PAL failure.
    #[error("sandbox operation failed")]
    Io(#[from] io::Error),
}

struct OpenHandle<F> {
    slot: u32,
    generation: u16,
    file: SandboxFile<F>,
}

/// One guest session over a [`Sandbox`] with a bounded set of open handles.
pub struct Broker<P: Pal> {
    sandbox: Sandbox<P>,
    handles: HashMap<HandleId, OpenHandle<P::File>>,
    /// Slots that can issue a handle, each with the generation its next handle carries.
    free_slots: Vec<(u32, u16)>,
    /// Number of slot numbers handed out so far; numbers at or above this are never used.
    slots_issued: u32,
    max_handles: u32,
}

impl<P: Pal> Broker<P> {
    /// Creates a session allowing at most `max_handles` simultaneous handles.
    ///
    /// Slot numbers occupy the 32-bit slot field of a [`HandleId`], so the limit is a `u32`.
    #[must_use]
    pub fn new(sandbox: Sandbox<P>, max_handles: u32) -> Self {
        Self {
            sandbox,
            handles: HashMap::new(),
            free_slots: Vec::new(),
            slots_issued: 0,
            max_handles,
        }
    }

    /// Opens a virtual path and returns a session-local handle.
    ///
    /// # Errors
    /// [`BrokerError::TableFull`] when the session is at its handle limit or every slot is
    /// retired, and path, policy, and PAL errors as [`BrokerError::Io`].
    pub fn open(&mut self, path: &str, options: OpenOptions) -> Result<HandleId, BrokerError> {
        let virtual_path = VirtualPath::parse(path)?;
        let (slot, generation) = self.take_slot()?;
        let file = match self.sandbox.open(&virtual_path, options) {
            Ok(file) => file,
            Err(source) => {
                // No ID was issued for this slot, so it can be offered again unchanged.
                self.free_slots.push((slot, generation));
                return Err(BrokerError::Io(source));
            }
        };
        let id = HandleId::new(slot, generation);
        self.handles.insert(
            id,
            OpenHandle {
                slot,
                generation,
                file,
            },
        );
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
    /// The count never exceeds `data.len()`, and `data.len()` is at most [`MAX_IO_BYTES`], so the
    /// count always fits the wire's `u16` field.
    ///
    /// # Errors
    /// [`BrokerError::TooLarge`], [`BrokerError::InvalidHandle`], or [`BrokerError::Io`].
    /// A PAL that reports more bytes than were offered fails with
    /// [`io::ErrorKind::InvalidData`].
    pub fn write(&self, id: HandleId, data: &[u8]) -> Result<u16, BrokerError> {
        if data.len() > MAX_IO_BYTES {
            return Err(BrokerError::TooLarge);
        }
        let file = self.handle(id)?;
        let written = self.sandbox.write(file, data)?;
        // The sandbox never reports more than `data.len()`, which is at most `MAX_IO_BYTES`, so the
        // clamp is a no-op. It keeps the narrowing lossless without an unreachable error arm; if it
        // ever applied, reporting fewer bytes would still be a legal short write.
        Ok(written.min(usize::from(u16::MAX)) as u16)
    }

    /// Closes a handle, releasing its slot for reuse under the next generation.
    ///
    /// # Errors
    /// [`BrokerError::InvalidHandle`] for unknown or already closed IDs.
    pub fn close(&mut self, id: HandleId) -> Result<(), BrokerError> {
        let entry = self.handles.remove(&id).ok_or(BrokerError::InvalidHandle)?;
        // A slot at the last generation is retired rather than reused, so its old IDs never return.
        if let Some(next) = entry.generation.checked_add(1) {
            self.free_slots.push((entry.slot, next));
        }
        Ok(())
    }

    fn take_slot(&mut self) -> Result<(u32, u16), BrokerError> {
        if let Some(slot) = self.free_slots.pop() {
            return Ok(slot);
        }
        if self.slots_issued >= self.max_handles {
            return Err(BrokerError::TableFull);
        }
        let slot = self.slots_issued;
        // Cannot saturate: `slots_issued < max_handles <= u32::MAX` was checked above.
        self.slots_issued = self.slots_issued.saturating_add(1);
        Ok((slot, 0))
    }

    fn handle(&self, id: HandleId) -> Result<&SandboxFile<P::File>, BrokerError> {
        self.handles
            .get(&id)
            .map(|open| &open.file)
            .ok_or(BrokerError::InvalidHandle)
    }
}
