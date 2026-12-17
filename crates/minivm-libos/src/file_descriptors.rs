//! Bounded file-descriptor table for namespace-owned files and directories.

use crate::namespace::{
    DirectoryEntry, FsError, FsHandle, MountTable, NamespaceError, NodeKind, ObjectMetadata,
};
use crate::usize_to_u64;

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

    /// Owner permission bits an object's mode must carry to open with this access.
    const fn required_mode(self) -> u16 {
        match self {
            Self::ReadOnly => 0o400,
            Self::WriteOnly => 0o200,
            Self::ReadWrite => 0o600,
        }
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
    directory_cursor: Option<u64>,
}

impl DescriptorSlot<'_> {
    fn empty() -> Self {
        Self {
            generation: 0,
            handle: None,
            access: FileAccess::ReadOnly,
            offset: 0,
            directory_cursor: None,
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
    /// The opened object is not a regular file or directory.
    NotRegularFile,
    /// The opened object is a directory and does not support byte I/O.
    IsDirectory,
    /// The opened object is not a directory.
    NotDirectory,
    /// The descriptor does not grant the requested operation.
    PermissionDenied,
    /// A seek or offset update would leave the representable `u64` range.
    InvalidSeek,
    /// The underlying mount namespace rejected the operation.
    Namespace(NamespaceError),
}

/// Bounded file and directory descriptors over a mounted filesystem namespace.
///
/// Each open descriptor retains the resolved namespace object handle, so rename or
/// path changes do not redirect its ordinary I/O. `N` bounds storage without heap
/// allocation. This table models descriptor access and offsets and enforces an object's
/// virtual owner permission bits when the descriptor is opened (there are no users or groups,
/// so group and other bits are reported but never consulted). Later mode changes do not
/// affect descriptors that are already open. It does not provide host isolation. Directory
/// descriptors support enumeration; byte reads, writes, and resize operations require
/// regular files.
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

    /// Open a regular file or directory by virtual path and assign access rights.
    ///
    /// The namespace is consulted before a slot is reserved, so failed opens do not
    /// consume descriptors. A full table is reported before path lookup.
    ///
    /// The object's reported mode must carry the owner read bit for `ReadOnly`, the owner
    /// write bit for `WriteOnly`, and both for `ReadWrite`. Translators that report no
    /// metadata ([`FsError::Unsupported`]) are not mode-checked.
    ///
    /// # Errors
    ///
    /// [`DescriptorError::CapacityExceeded`] when no slot is free or can still advance its
    /// generation, [`DescriptorError::NotRegularFile`] for unsupported object kinds,
    /// [`DescriptorError::PermissionDenied`] when the object's mode lacks the requested
    /// access, or [`DescriptorError::Namespace`] when path lookup or a metadata query fails.
    pub fn open<const M: usize>(
        &mut self,
        mounts: &MountTable<'a, M>,
        path: &str,
        access: FileAccess,
    ) -> Result<FileDescriptor, DescriptorError> {
        let Some((slot_index, generation)) = self.reusable_slot() else {
            return Err(DescriptorError::CapacityExceeded);
        };
        let handle = mounts.lookup(path).map_err(DescriptorError::Namespace)?;
        if !matches!(handle.kind(), NodeKind::File | NodeKind::Directory) {
            return Err(DescriptorError::NotRegularFile);
        }
        match mounts.metadata(handle) {
            Ok(metadata) if metadata.mode & access.required_mode() != access.required_mode() => {
                return Err(DescriptorError::PermissionDenied);
            }
            Ok(_) | Err(NamespaceError::Translator(FsError::Unsupported)) => {}
            Err(error) => return Err(DescriptorError::Namespace(error)),
        }
        let descriptor = FileDescriptor {
            slot: slot_index,
            generation,
        };
        let slot = &mut self.slots[slot_index];
        slot.generation = generation;
        slot.handle = Some(handle);
        slot.access = access;
        slot.offset = 0;
        slot.directory_cursor = (handle.kind() == NodeKind::Directory).then_some(0);
        Ok(descriptor)
    }

    /// Read from a descriptor and advance its current offset by the bytes returned.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::PermissionDenied`] when read access is absent,
    /// [`DescriptorError::IsDirectory`] for a directory descriptor,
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
        if handle.kind() == NodeKind::Directory {
            return Err(DescriptorError::IsDirectory);
        }
        if output.is_empty() {
            return Ok(0);
        }
        let maximum_count = usize_to_u64(output.len());
        slot.offset
            .checked_add(maximum_count)
            .ok_or(DescriptorError::InvalidSeek)?;
        let offset = slot.offset;
        let bytes_read = mounts
            .read(handle, offset, output)
            .map_err(DescriptorError::Namespace)?;
        // MountTable rejects counts above `output.len()`, so this sum stays within the bound
        // checked above. Saturating keeps the update panic-free without an unreachable error path.
        slot.offset = offset.saturating_add(usize_to_u64(bytes_read));
        Ok(bytes_read)
    }

    /// Write to a descriptor and advance its current offset by the bytes accepted.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::PermissionDenied`] when write access is absent,
    /// [`DescriptorError::IsDirectory`] for a directory descriptor,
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
        if handle.kind() == NodeKind::Directory {
            return Err(DescriptorError::IsDirectory);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let maximum_count = usize_to_u64(input.len());
        slot.offset
            .checked_add(maximum_count)
            .ok_or(DescriptorError::InvalidSeek)?;
        let offset = slot.offset;
        let bytes_written = mounts
            .write(handle, offset, input)
            .map_err(DescriptorError::Namespace)?;
        // MountTable rejects counts above `input.len()`, so this sum stays within the bound
        // checked above. Saturating keeps the update panic-free without an unreachable error path.
        slot.offset = offset.saturating_add(usize_to_u64(bytes_written));
        Ok(bytes_written)
    }

    /// Set or adjust a descriptor's current byte offset.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::IsDirectory`] for a directory descriptor, or
    /// [`DescriptorError::InvalidSeek`] when a relative seek underflows or overflows.
    /// Failed seeks leave the current offset unchanged.
    pub fn seek(
        &mut self,
        descriptor: FileDescriptor,
        from: SeekFrom,
    ) -> Result<u64, DescriptorError> {
        let (slot, handle) = self.slot_mut(descriptor)?;
        if handle.kind() == NodeKind::Directory {
            return Err(DescriptorError::IsDirectory);
        }
        let next_offset = match from {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(delta) if delta >= 0 => slot
                .offset
                .checked_add(delta.unsigned_abs())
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
    /// [`DescriptorError::PermissionDenied`] when the descriptor is not writable,
    /// [`DescriptorError::IsDirectory`] for a directory descriptor, or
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
        if handle.kind() == NodeKind::Directory {
            return Err(DescriptorError::IsDirectory);
        }
        mounts
            .set_len(handle, length)
            .map_err(DescriptorError::Namespace)
    }

    /// Return the size, mode, and modification tick of the object a descriptor refers to.
    ///
    /// The query reads the live object, so it reflects writes and mode changes made after the
    /// descriptor was opened. This bounded capability API requires read access; it does not
    /// implement Linux `fstat` permission semantics.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle, or
    /// [`DescriptorError::PermissionDenied`] when read access is absent, or
    /// [`DescriptorError::Namespace`] when the translator reports no metadata or rejects it.
    pub fn stat<const M: usize>(
        &self,
        mounts: &MountTable<'a, M>,
        descriptor: FileDescriptor,
    ) -> Result<ObjectMetadata, DescriptorError> {
        let handle = self.handle(descriptor)?;
        if !self.slots[descriptor.slot].access.can_read() {
            return Err(DescriptorError::PermissionDenied);
        }
        mounts.metadata(handle).map_err(DescriptorError::Namespace)
    }

    /// Replace the permission bits of the object a descriptor refers to.
    ///
    /// Requires write access. The new mode governs later opens only; changing it does not
    /// revoke capabilities already granted to open descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle, or
    /// [`DescriptorError::PermissionDenied`] when write access is absent, or
    /// [`DescriptorError::Namespace`] when the translator rejects the mode change.
    pub fn set_mode<const M: usize>(
        &self,
        mounts: &MountTable<'a, M>,
        descriptor: FileDescriptor,
        mode: u16,
    ) -> Result<(), DescriptorError> {
        let handle = self.handle(descriptor)?;
        if !self.slots[descriptor.slot].access.can_write() {
            return Err(DescriptorError::PermissionDenied);
        }
        mounts
            .set_mode(handle, mode)
            .map_err(DescriptorError::Namespace)
    }

    /// Set the logical modification tick of the object a descriptor refers to.
    ///
    /// The tick is caller-supplied because the libOS has no clock. Like `futimens`, this
    /// requires write access in this capability API.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle, or
    /// [`DescriptorError::PermissionDenied`] when write access is absent, or
    /// [`DescriptorError::Namespace`] when the translator rejects the update.
    pub fn set_modified<const M: usize>(
        &self,
        mounts: &MountTable<'a, M>,
        descriptor: FileDescriptor,
        tick: u64,
    ) -> Result<(), DescriptorError> {
        let handle = self.handle(descriptor)?;
        if !self.slots[descriptor.slot].access.can_write() {
            return Err(DescriptorError::PermissionDenied);
        }
        mounts
            .set_modified(handle, tick)
            .map_err(DescriptorError::Namespace)
    }

    /// Read the next directory entry and advance its cursor when an entry is returned.
    ///
    /// The directory descriptor must have read access. End-of-directory returns `None`
    /// and leaves the cursor at its terminal position.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::InvalidDescriptor`] for a stale or unknown handle,
    /// [`DescriptorError::PermissionDenied`] when read access is absent,
    /// [`DescriptorError::NotDirectory`] when the descriptor refers to a file, or
    /// [`DescriptorError::Namespace`] when enumeration fails.
    pub fn read_dir<'b, const M: usize>(
        &mut self,
        mounts: &'b MountTable<'a, M>,
        descriptor: FileDescriptor,
    ) -> Result<Option<DirectoryEntry<'b>>, DescriptorError> {
        let (slot, handle) = self.slot_mut(descriptor)?;
        if !slot.access.can_read() {
            return Err(DescriptorError::PermissionDenied);
        }
        let Some(cursor) = slot.directory_cursor else {
            return Err(DescriptorError::NotDirectory);
        };
        let entry = mounts
            .read_dir(handle, cursor)
            .map_err(DescriptorError::Namespace)?;
        if let Some(directory_entry) = entry {
            slot.directory_cursor = Some(directory_entry.next_cursor);
        }
        Ok(entry)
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
        slot.directory_cursor = None;
        Ok(())
    }

    /// Find the first free slot that can still advance its generation.
    ///
    /// A slot at `u64::MAX` is never selected again. Its old descriptors therefore cannot
    /// become valid by wrapping, and the slot is retired without a separate error path.
    fn reusable_slot(&self) -> Option<(usize, u64)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.handle.is_none())
            .find_map(|(index, slot)| {
                slot.generation
                    .checked_add(1)
                    .map(|generation| (index, generation))
            })
    }

    fn handle(&self, descriptor: FileDescriptor) -> Result<FsHandle<'a>, DescriptorError> {
        let slot = self
            .slots
            .get(descriptor.slot)
            .ok_or(DescriptorError::InvalidDescriptor)?;
        if slot.generation != descriptor.generation {
            return Err(DescriptorError::InvalidDescriptor);
        }
        slot.handle.ok_or(DescriptorError::InvalidDescriptor)
    }

    fn slot_mut(
        &mut self,
        descriptor: FileDescriptor,
    ) -> Result<(&mut DescriptorSlot<'a>, FsHandle<'a>), DescriptorError> {
        let handle = self.handle(descriptor)?;
        // `handle` succeeded, so `descriptor.slot` is in range.
        Ok((&mut self.slots[descriptor.slot], handle))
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
            Self::NotRegularFile => {
                formatter.write_str("object is not a regular file or directory")
            }
            Self::IsDirectory => formatter.write_str("object is a directory"),
            Self::NotDirectory => formatter.write_str("object is not a directory"),
            Self::PermissionDenied => formatter.write_str("file descriptor access denied"),
            Self::InvalidSeek => formatter.write_str("invalid file offset"),
            Self::Namespace(error) => write!(formatter, "filesystem namespace error: {error:?}"),
        }
    }
}

impl core::error::Error for DescriptorError {}
