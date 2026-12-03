//! Fixed-capacity, caller-backed writable filesystem translator.

use core::cell::{Cell, RefCell};

use crate::namespace::{
    DirectoryEntry, FilesystemTranslator, FsError, NodeKind, TranslatorId, TranslatorNode,
};

const _: () = assert!(usize::BITS <= u64::BITS);

/// A writable in-memory filesystem containing one file at its root.
///
/// The caller supplies fixed-capacity storage. Writes may be partial at the end of
/// that storage; holes created by writes beyond EOF are filled with zero bytes.
pub struct RamFs<'a> {
    id: TranslatorId,
    name: &'a str,
    storage: RefCell<&'a mut [u8]>,
    length: Cell<usize>,
}

impl<'a> RamFs<'a> {
    /// Create a writable filesystem backed by caller-owned storage.
    ///
    /// The storage is zero-filled before `initial` is copied into it.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] when `name` is not one path component or `initial`
    /// does not fit within `storage`.
    pub fn new(
        id: TranslatorId,
        name: &'a str,
        storage: &'a mut [u8],
        initial: &[u8],
    ) -> Result<Self, FsError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
            || initial.len() > storage.len()
        {
            return Err(FsError::Io);
        }
        storage.fill(0);
        storage[..initial.len()].copy_from_slice(initial);
        let initial_length = initial.len();
        Ok(Self {
            id,
            name,
            storage: RefCell::new(storage),
            length: Cell::new(initial_length),
        })
    }
}

impl FilesystemTranslator for RamFs<'_> {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            path if path == self.name => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn lookup_at(&self, directory_id: u64, name: &str) -> Result<TranslatorNode, FsError> {
        if directory_id != 0 {
            return Err(FsError::NotDirectory);
        }
        self.lookup(name)
    }

    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            1 => {
                if output.is_empty() {
                    return Ok(0);
                }
                let length = self.length.get();
                if offset >= length as u64 {
                    return Ok(0);
                }
                // The checked bound proves this index is in range and fits `usize`.
                let offset = offset as usize;
                // No translator callback can re-enter this private storage borrow.
                let storage = self.storage.borrow();
                let count = core::cmp::min(length - offset, output.len());
                output[..count].copy_from_slice(&storage[offset..offset + count]);
                Ok(count)
            }
            _ => Err(FsError::NotFound),
        }
    }

    fn write(&self, object_id: u64, offset: u64, input: &[u8]) -> Result<usize, FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            1 => {
                if input.is_empty() {
                    return Ok(0);
                }
                // No translator callback can re-enter this private storage borrow.
                let mut storage = self.storage.borrow_mut();
                if offset >= storage.len() as u64 {
                    return Ok(0);
                }
                // The checked bound proves this index is in range and fits `usize`.
                let offset = offset as usize;
                let length = self.length.get();
                if offset > length {
                    storage[length..offset].fill(0);
                }
                let count = core::cmp::min(input.len(), storage.len() - offset);
                let end = offset + count;
                storage[offset..end].copy_from_slice(&input[..count]);
                self.length.set(core::cmp::max(length, end));
                Ok(count)
            }
            _ => Err(FsError::NotFound),
        }
    }

    fn set_len(&self, object_id: u64, length: u64) -> Result<(), FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            1 => {
                let mut storage = self.storage.borrow_mut();
                if length > storage.len() as u64 {
                    return Err(FsError::Io);
                }
                // The capacity check and the type-level width bound make this conversion lossless.
                let new_length = length as usize;
                let old_length = self.length.get();
                if new_length >= old_length {
                    storage[old_length..new_length].fill(0);
                } else {
                    storage[new_length..old_length].fill(0);
                }
                self.length.set(new_length);
                Ok(())
            }
            _ => Err(FsError::NotFound),
        }
    }

    fn read_dir(&self, object_id: u64, cursor: u64) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        if object_id != 0 {
            return Err(FsError::NotDirectory);
        }
        match cursor {
            0 => Ok(Some(DirectoryEntry {
                name: self.name,
                object_id: 1,
                kind: NodeKind::File,
                next_cursor: 1,
            })),
            1 => Ok(None),
            _ => Err(FsError::Io),
        }
    }
}
