//! A bounded-lifetime, read-only in-memory filesystem translator.

use crate::namespace::{
    DirectoryEntry, FilesystemTranslator, FsError, NodeKind, ObjectMetadata, TranslatorId,
    TranslatorNode,
};
use crate::{u64_to_usize, usize_to_u64};

/// A read-only in-memory filesystem containing one file at its root.
///
/// Names and file bytes are borrowed from the caller, so construction allocates no
/// memory and directory entries can safely return borrowed names through the
/// [`FilesystemTranslator`] interface. Mutating translator operations remain unsupported.
pub struct MemFs {
    id: TranslatorId,
    name: &'static str,
    contents: &'static [u8],
    modified: u64,
}

impl MemFs {
    /// Create a read-only filesystem with one named root file.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] when `name` is not a valid single path component.
    pub fn new(
        id: TranslatorId,
        name: &'static str,
        contents: &'static [u8],
    ) -> Result<Self, FsError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(FsError::Io);
        }
        Ok(Self {
            id,
            name,
            contents,
            modified: 0,
        })
    }

    /// Supply the file's immutable logical modification tick (zero by default).
    ///
    /// No clock is read and no ordering is imposed; units and monotonicity belong to the caller.
    /// The root retains tick zero. Runtime metadata mutations remain unsupported.
    #[must_use]
    pub const fn with_modified(mut self, tick: u64) -> Self {
        self.modified = tick;
        self
    }
}

impl FilesystemTranslator for MemFs {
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

    fn metadata(&self, object_id: u64) -> Result<ObjectMetadata, FsError> {
        match object_id {
            0 => Ok(ObjectMetadata {
                size: 0,
                mode: 0o555,
                modified: 0,
            }),
            1 => Ok(ObjectMetadata {
                size: usize_to_u64(self.contents.len()),
                mode: 0o444,
                modified: self.modified,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            1 => {
                if output.is_empty() {
                    return Ok(0);
                }
                if offset >= usize_to_u64(self.contents.len()) {
                    return Ok(0);
                }
                // The bound above keeps `offset` below `contents.len()`, so the slice is in range.
                let start = u64_to_usize(offset);
                let remaining = &self.contents[start..];
                let count = core::cmp::min(remaining.len(), output.len());
                output[..count].copy_from_slice(&remaining[..count]);
                Ok(count)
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
