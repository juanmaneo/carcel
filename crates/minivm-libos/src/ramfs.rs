//! Fixed-capacity, caller-backed writable filesystem translator.

use core::{cell::RefCell, fmt};

use crate::namespace::{
    DirectoryEntry, FilesystemTranslator, FsError, NodeKind, TranslatorId, TranslatorNode,
};

const _: () = assert!(usize::BITS <= u64::BITS);

/// Caller-backed storage for one root file when constructing [`RamFs`].
///
/// The initial bytes are copied into the zero-filled storage when the filesystem is built.
pub struct RamFile<'a, 'b> {
    name: &'a str,
    storage: &'a mut [u8],
    initial: &'b [u8],
}

impl<'a, 'b> RamFile<'a, 'b> {
    /// Describe a fixed-capacity root file for [`RamFs::from_files`].
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if `name` is not one safe path component or if `initial`
    /// exceeds the available storage.
    pub fn new(name: &'a str, storage: &'a mut [u8], initial: &'b [u8]) -> Result<Self, FsError> {
        if !is_valid_name(name) || initial.len() > storage.len() {
            return Err(FsError::Io);
        }
        Ok(Self {
            name,
            storage,
            initial,
        })
    }
}

impl fmt::Debug for RamFile<'_, '_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RamFile")
            .field("name", &self.name)
            .field("capacity", &self.storage.len())
            .field("initial_length", &self.initial.len())
            .finish()
    }
}

struct FileStorage<'a> {
    name: &'a str,
    storage: &'a mut [u8],
    length: usize,
}

/// A writable in-memory filesystem containing a fixed set of root files.
///
/// The caller supplies fixed-capacity storage for each file. Writes may be partial at the
/// end of that storage; holes created by writes beyond EOF are filled with zero bytes.
/// Object IDs are assigned by array order and remain stable for the filesystem's lifetime.
pub struct RamFs<'a, const N: usize = 1> {
    id: TranslatorId,
    files: RefCell<[FileStorage<'a>; N]>,
}

impl<'a, const N: usize> RamFs<'a, N> {
    /// Create a writable filesystem from a fixed array of caller-backed root files.
    ///
    /// Duplicate names are rejected before any backing storage is modified. `N` is the
    /// maximum number of files and may be zero for an empty filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if two files have the same name.
    pub fn from_files<'b>(id: TranslatorId, files: [RamFile<'a, 'b>; N]) -> Result<Self, FsError> {
        for (index, file) in files.iter().enumerate() {
            if files[..index]
                .iter()
                .any(|previous| previous.name == file.name)
            {
                return Err(FsError::Io);
            }
        }
        let file_storage = files.map(|file| {
            let RamFile {
                name,
                storage,
                initial,
            } = file;
            storage.fill(0);
            storage[..initial.len()].copy_from_slice(initial);
            FileStorage {
                name,
                storage,
                length: initial.len(),
            }
        });
        Ok(Self {
            id,
            files: RefCell::new(file_storage),
        })
    }

    fn file_index(object_id: u64) -> Option<usize> {
        let requested_index = object_id.wrapping_sub(1);
        (0..N).find(|index| *index as u64 == requested_index)
    }
}

impl<'a> RamFs<'a, 1> {
    /// Create a writable filesystem containing one named root file.
    ///
    /// The storage is zero-filled before `initial` is copied into it.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] when `name` is not one path component or `initial`
    /// does not fit within `storage`.
    pub fn new<'b>(
        id: TranslatorId,
        name: &'a str,
        storage: &'a mut [u8],
        initial: &'b [u8],
    ) -> Result<Self, FsError> {
        let file = RamFile::new(name, storage, initial)?;
        Self::from_files(id, [file])
    }
}

impl<const N: usize> FilesystemTranslator for RamFs<'_, N> {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        if relative_path.is_empty() {
            return Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            });
        }
        let files = self.files.borrow();
        files
            .iter()
            .enumerate()
            .find(|(_, file)| file.name == relative_path)
            .map(|(index, _)| TranslatorNode {
                object_id: index as u64 + 1,
                kind: NodeKind::File,
            })
            .ok_or(FsError::NotFound)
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
            _ => {
                let Some(index) = Self::file_index(object_id) else {
                    return Err(FsError::NotFound);
                };
                if output.is_empty() {
                    return Ok(0);
                }
                let files = self.files.borrow();
                let file = &files[index];
                if offset >= file.length as u64 {
                    return Ok(0);
                }
                // The checked bound proves this index is in range and fits `usize`.
                let offset = offset as usize;
                let count = core::cmp::min(file.length - offset, output.len());
                output[..count].copy_from_slice(&file.storage[offset..offset + count]);
                Ok(count)
            }
        }
    }

    fn write(&self, object_id: u64, offset: u64, input: &[u8]) -> Result<usize, FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            _ => {
                let Some(index) = Self::file_index(object_id) else {
                    return Err(FsError::NotFound);
                };
                if input.is_empty() {
                    return Ok(0);
                }
                let mut files = self.files.borrow_mut();
                let file = &mut files[index];
                if offset >= file.storage.len() as u64 {
                    return Ok(0);
                }
                // The checked bound proves this index is in range and fits `usize`.
                let offset = offset as usize;
                if offset > file.length {
                    file.storage[file.length..offset].fill(0);
                }
                let count = core::cmp::min(input.len(), file.storage.len() - offset);
                let end = offset + count;
                file.storage[offset..end].copy_from_slice(&input[..count]);
                file.length = core::cmp::max(file.length, end);
                Ok(count)
            }
        }
    }

    fn set_len(&self, object_id: u64, length: u64) -> Result<(), FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            _ => {
                let Some(index) = Self::file_index(object_id) else {
                    return Err(FsError::NotFound);
                };
                let mut files = self.files.borrow_mut();
                let file = &mut files[index];
                if length > file.storage.len() as u64 {
                    return Err(FsError::Io);
                }
                // The capacity check and the type-level width bound make this conversion lossless.
                let new_length = length as usize;
                if new_length >= file.length {
                    file.storage[file.length..new_length].fill(0);
                } else {
                    file.storage[new_length..file.length].fill(0);
                }
                file.length = new_length;
                Ok(())
            }
        }
    }

    fn read_dir(&self, object_id: u64, cursor: u64) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        if object_id != 0 {
            return Err(FsError::NotDirectory);
        }
        let files = self.files.borrow();
        if let Some((index, file)) = files
            .iter()
            .enumerate()
            .find(|(index, _)| *index as u64 == cursor)
        {
            return Ok(Some(DirectoryEntry {
                name: file.name,
                object_id: index as u64 + 1,
                kind: NodeKind::File,
                next_cursor: cursor + 1,
            }));
        }
        if cursor == N as u64 {
            Ok(None)
        } else {
            Err(FsError::Io)
        }
    }
}

fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}
