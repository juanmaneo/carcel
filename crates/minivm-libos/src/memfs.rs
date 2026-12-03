//! A bounded-lifetime, read-only in-memory filesystem translator.

use crate::namespace::{
    DirectoryEntry, FilesystemTranslator, FsError, NodeKind, TranslatorId, TranslatorNode,
};

const _: () = assert!(usize::BITS <= u64::BITS);

/// A read-only in-memory filesystem containing one file at its root.
///
/// Names and file bytes are borrowed from the caller, so construction allocates no
/// memory and directory entries can safely return borrowed names through the
/// [`FilesystemTranslator`] interface. Mutating translator operations remain unsupported.
pub struct MemFs {
    id: TranslatorId,
    name: &'static str,
    contents: &'static [u8],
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
        Ok(Self { id, name, contents })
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

    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError> {
        match object_id {
            0 => Err(FsError::IsDirectory),
            1 => {
                if output.is_empty() {
                    return Ok(0);
                }
                if offset >= self.contents.len() as u64 {
                    return Ok(0);
                }
                // The bound above keeps `offset` below `contents.len()`, so this conversion cannot fail.
                let start = usize::try_from(offset).map_err(|_| FsError::Io)?;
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
