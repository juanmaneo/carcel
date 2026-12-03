//! Bounded file-descriptor table for namespace-owned regular files.

use crate::namespace::{FsHandle, MountTable, NamespaceError, NodeKind};

const _: () = assert!(usize::BITS <= u64::BITS);

/// Access rights granted when a file descriptor is opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FileAccess {
    /// Permit reads but reject writes.
    ReadOnly,
    /// Permit writes but reject reads.
    WriteOnly,
    /// Permit both reads and writes.
    ReadWrite,
}

impl FileAccess {
    const fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    const fn can_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }
}

/// A supported file position adjustment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SeekFrom {
    /// Set the position to an absolute byte offset.
    Start(u64),
    /// Adjust the position relative to its current value.
    Current(i64),
}

/// Opaque, generation-checked reference to one descriptor-table slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileDescriptor {
    slot: usize,
    generation: u64,
}

struct DescriptorSlot<'a> {
    generation: u64,
    handle: Option<FsHandle<'a>>,
    access: FileAccess,
    offset: u64,
}

impl DescriptorSlot<'_> {
    fn empty() -> Self {
        Self {
            generation: 0,
            handle: None,
            access: FileAccess::ReadOnly,
            offset: 0,
        }
    }
}

/// Failure returned by file-descriptor operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DescriptorError {
    /// The fixed descriptor table has no available slot.
    CapacityExceeded,
    /// The supplied descriptor is closed, stale, or outside this table.
    InvalidDescriptor,
    /// The opened object is not a regular file.
    NotRegularFile,
    /// The descriptor does not grant the requested operation.
    PermissionDenied,
    /// A seek or offset update would leave the representable `u64` range.
    InvalidSeek,
    /// A slot's generation counter cannot be advanced.
    GenerationExhausted,
    /// The underlying mount namespace rejected the operation.
    Namespace(NamespaceError),
}

/// Bounded file descriptors over a mounted filesystem namespace.
///
/// Each open descriptor retains the resolved namespace object handle, so rename or
/// path changes do not redirect its ordinary I/O. `N` bounds storage without heap
/// allocation. This table models descriptor access and offsets; it does not itself
/// apply virtual mode bits or host isolation.
pub struct FileDescriptorTable<'a, const N: usize> {
    slots: [DescriptorSlot<'a>; N],
}

impl<'a, const N: usize> FileDescriptorTable<'a, N> {
    /// Create an empty file-descriptor table with capacity `N`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| DescriptorSlot::empty()),
        }
    }

    /// Open a regular file by virtual path and assign the requested access rights.
    ///
    /// The namespace is consulted before a slot is reserved, so failed opens do not
    /// consume descriptors. A full table is reported before path lookup.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::CapacityExceeded`] when no slot is free,
    /// [`DescriptorError::NotRegularFile`] for non-file objects,
    /// [`DescriptorError::GenerationExhausted`] when a reusable slot's generation
    /// cannot advance, or [`DescriptorError::Namespace`] when path lookup fails.
    pub fn open<const M: usize>(
        &mut self,
        mounts: &MountTable<'a, M>,
        path: &str,
        access: FileAccess,
    ) -> Result<FileDescriptor, DescriptorError> {
        let Some(slot_index) = self.slots.iter().position(|slot| slot.handle.is_none()) else {
            return Err(DescriptorError::CapacityExceeded);
        };
        let handle = mounts.lookup(path).map_err(DescriptorError::Namespace)?;
        if handle.kind() != NodeKind::File {
            return Err(DescriptorError::NotRegularFile);
        }
        let generation = self.slots[slot_index]
            .generation
            .checked_add(1)
            // Wrapping could make a stale descriptor valid again, so exhausted slots fail closed.
            .ok_or(DescriptorError::GenerationExhausted)?;
        let descriptor = FileDescriptor {
            slot: slot_index,
            generation,
        };
        let slot = &mut self.slots[slot_index];
        slot.generation = generation;
        slot.handle = Some(handle);
        slot.access = access;
        slot.offset = 0;
        Ok(descriptor)
    }

    /// Read from a descriptor and advance its current offset by the bytes returned.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::PermissionDenied`] when read access is absent,
    /// [`DescriptorError::InvalidSeek`] if the possible offset range overflows, or
    /// [`DescriptorError::Namespace`] when the namespace or translator rejects I/O.
    pub fn read<const M: usize>(
        &mut self,
        mounts: &MountTable<'a, M>,
        descriptor: FileDescriptor,
        output: &mut [u8],
    ) -> Result<usize, DescriptorError> {
        let (slot, handle) = self.slot_mut(descriptor)?;
        if !slot.access.can_read() {
            return Err(DescriptorError::PermissionDenied);
        }
        if output.is_empty() {
            return Ok(0);
        }
        let maximum_count = output.len() as u64;
        slot.offset
            .checked_add(maximum_count)
            .ok_or(DescriptorError::InvalidSeek)?;
        let offset = slot.offset;
        let bytes_read = mounts
            .read(handle, offset, output)
            .map_err(DescriptorError::Namespace)?;
        // MountTable guarantees bytes_read <= output.len(), whose maximum offset was checked above.
        slot.offset = offset + bytes_read as u64;
        Ok(bytes_read)
    }

    /// Write to a descriptor and advance its current offset by the bytes accepted.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::PermissionDenied`] when write access is absent,
    /// [`DescriptorError::InvalidSeek`] if the possible offset range overflows, or
    /// [`DescriptorError::Namespace`] when the namespace or translator rejects I/O.
    pub fn write<const M: usize>(
        &mut self,
        mounts: &MountTable<'a, M>,
        descriptor: FileDescriptor,
        input: &[u8],
    ) -> Result<usize, DescriptorError> {
        let (slot, handle) = self.slot_mut(descriptor)?;
        if !slot.access.can_write() {
            return Err(DescriptorError::PermissionDenied);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let maximum_count = input.len() as u64;
        slot.offset
            .checked_add(maximum_count)
            .ok_or(DescriptorError::InvalidSeek)?;
        let offset = slot.offset;
        let bytes_written = mounts
            .write(handle, offset, input)
            .map_err(DescriptorError::Namespace)?;
        // MountTable guarantees bytes_written <= input.len(), whose maximum offset was checked above.
        slot.offset = offset + bytes_written as u64;
        Ok(bytes_written)
    }

    /// Set or adjust a descriptor's current byte offset.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle
    /// and [`DescriptorError::InvalidSeek`] when a relative seek underflows or
    /// overflows. Failed seeks leave the current offset unchanged.
    pub fn seek(
        &mut self,
        descriptor: FileDescriptor,
        from: SeekFrom,
    ) -> Result<u64, DescriptorError> {
        let (slot, _) = self.slot_mut(descriptor)?;
        let next_offset = match from {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(delta) if delta >= 0 => slot
                .offset
                .checked_add(delta as u64)
                .ok_or(DescriptorError::InvalidSeek)?,
            SeekFrom::Current(delta) => slot
                .offset
                .checked_sub(delta.unsigned_abs())
                .ok_or(DescriptorError::InvalidSeek)?,
        };
        slot.offset = next_offset;
        Ok(next_offset)
    }

    /// Set a writable descriptor's file length without changing its current offset.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::PermissionDenied`] when the descriptor is not writable, or
    /// [`DescriptorError::Namespace`] when the namespace or translator rejects resizing.
    pub fn set_len<const M: usize>(
        &mut self,
        mounts: &MountTable<'a, M>,
        descriptor: FileDescriptor,
        length: u64,
    ) -> Result<(), DescriptorError> {
        let (slot, handle) = self.slot_mut(descriptor)?;
        if !slot.access.can_write() {
            return Err(DescriptorError::PermissionDenied);
        }
        mounts
            .set_len(handle, length)
            .map_err(DescriptorError::Namespace)
    }

    /// Close a descriptor and make its slot available for a later open.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle.
    pub fn close(&mut self, descriptor: FileDescriptor) -> Result<(), DescriptorError> {
        let (slot, _) = self.slot_mut(descriptor)?;
        slot.handle = None;
        slot.offset = 0;
        Ok(())
    }

    fn slot_mut(
        &mut self,
        descriptor: FileDescriptor,
    ) -> Result<(&mut DescriptorSlot<'a>, FsHandle<'a>), DescriptorError> {
        let slot = self
            .slots
            .get_mut(descriptor.slot)
            .ok_or(DescriptorError::InvalidDescriptor)?;
        if slot.generation != descriptor.generation {
            return Err(DescriptorError::InvalidDescriptor);
        }
        let Some(handle) = slot.handle else {
            return Err(DescriptorError::InvalidDescriptor);
        };
        Ok((slot, handle))
    }
}

impl<const N: usize> Default for FileDescriptorTable<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Display for DescriptorError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CapacityExceeded => formatter.write_str("file descriptor table is full"),
            Self::InvalidDescriptor => formatter.write_str("invalid file descriptor"),
            Self::NotRegularFile => formatter.write_str("object is not a regular file"),
            Self::PermissionDenied => formatter.write_str("file descriptor access denied"),
            Self::InvalidSeek => formatter.write_str("invalid file offset"),
            Self::GenerationExhausted => {
                formatter.write_str("file descriptor generation exhausted")
            }
            Self::Namespace(error) => write!(formatter, "filesystem namespace error: {error:?}"),
        }
    }
}

impl core::error::Error for DescriptorError {}
