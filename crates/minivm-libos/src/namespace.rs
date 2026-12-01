//! Hurd-inspired mount namespace and filesystem translator routing.
//!
//! The namespace chooses which server owns a path. The server owns path lookup
//! and object semantics; handles then address objects by identity, not by path.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TranslatorId(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    File,
    Directory,
    Symlink,
    Device,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TranslatorNode {
    pub object_id: u64,
    pub kind: NodeKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    PermissionDenied,
    NotDirectory,
    IsDirectory,
    Io,
    Unsupported,
}

/// A filesystem server / translator. Paths passed to `lookup` are relative to
/// the mount root; returned object IDs remain owned by that translator.
pub trait FilesystemTranslator {
    fn id(&self) -> TranslatorId;
    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError>;
    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError>;
}

/// A stable reference to an object owned by a specific filesystem translator instance.
///
/// The lifetime ties the handle to the translator instance that created it, so a
/// different translator with a colliding [`TranslatorId`] cannot consume it.
#[derive(Clone, Copy)]
pub struct FsHandle<'a> {
    translator: &'a dyn FilesystemTranslator,
    translator_id: TranslatorId,
    object_id: u64,
    kind: NodeKind,
}

impl core::fmt::Debug for FsHandle<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("FsHandle")
            .field("translator_id", &self.translator_id)
            .field("object_id", &self.object_id)
            .field("kind", &self.kind)
            .finish()
    }
}

impl PartialEq for FsHandle<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.translator, other.translator)
            && self.translator_id == other.translator_id
            && self.object_id == other.object_id
            && self.kind == other.kind
    }
}

impl Eq for FsHandle<'_> {}

impl FsHandle<'_> {
    /// Return the kind of the referenced object.
    pub const fn kind(self) -> NodeKind {
        self.kind
    }

    /// Return the translator-local object identifier.
    pub const fn object_id(self) -> u64 {
        self.object_id
    }

    /// Return the public identifier of the owning translator instance.
    pub const fn translator_id(self) -> TranslatorId {
        self.translator_id
    }
}

#[derive(Clone, Copy)]
struct Mount<'a> {
    path: &'a str,
    translator: &'a dyn FilesystemTranslator,
}

/// Fixed-capacity mount namespace. Mounts route absolute virtual paths to
/// independent filesystem servers; the longest component-boundary prefix wins.
pub struct MountTable<'a, const N: usize> {
    mounts: [Option<Mount<'a>>; N],
    length: usize,
}

impl<'a, const N: usize> MountTable<'a, N> {
    pub fn new() -> Self {
        Self {
            mounts: [None; N],
            length: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.length
    }

    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn mount(
        &mut self,
        path: &'a str,
        translator: &'a dyn FilesystemTranslator,
    ) -> Result<(), NamespaceError> {
        if !is_canonical_path(path) {
            return Err(NamespaceError::InvalidPath);
        }
        if self.mounts[..self.length]
            .iter()
            .flatten()
            .any(|mount| mount.path == path)
        {
            return Err(NamespaceError::AlreadyMounted);
        }
        if self.mounts[..self.length].iter().flatten().any(|mount| {
            mount.translator.id() == translator.id() && !core::ptr::eq(mount.translator, translator)
        }) {
            return Err(NamespaceError::DuplicateTranslatorId);
        }
        if self.length == N {
            return Err(NamespaceError::MountTableFull);
        }
        self.mounts[self.length] = Some(Mount { path, translator });
        self.length += 1;
        Ok(())
    }

    pub fn lookup(&self, path: &str) -> Result<FsHandle<'a>, NamespaceError> {
        let (mount, relative) = self.route(path)?;
        let node = mount
            .translator
            .lookup(relative)
            .map_err(NamespaceError::Translator)?;
        Ok(FsHandle {
            translator: mount.translator,
            translator_id: mount.translator.id(),
            object_id: node.object_id,
            kind: node.kind,
        })
    }

    pub fn read(
        &self,
        handle: FsHandle<'_>,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, NamespaceError> {
        if handle.kind == NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::IsDirectory));
        }
        let translator = self.mounts[..self.length]
            .iter()
            .flatten()
            .find(|mount| core::ptr::eq(mount.translator, handle.translator))
            .map(|mount| mount.translator)
            .ok_or(NamespaceError::InvalidHandle)?;
        translator
            .read(handle.object_id, offset, output)
            .map_err(NamespaceError::Translator)
    }

    fn route<'b>(&self, path: &'b str) -> Result<(Mount<'a>, &'b str), NamespaceError> {
        if !is_canonical_path(path) {
            return Err(NamespaceError::InvalidPath);
        }
        let mount = self.mounts[..self.length]
            .iter()
            .flatten()
            .filter(|mount| path_is_under(path, mount.path))
            .max_by_key(|mount| mount.path.len())
            .copied()
            .ok_or(NamespaceError::NoTranslator)?;
        let suffix = if mount.path == "/" {
            path.strip_prefix('/').unwrap_or(path)
        } else {
            path.strip_prefix(mount.path).unwrap_or(path)
        };
        let relative = suffix.strip_prefix('/').unwrap_or(suffix);
        Ok((mount, relative))
    }
}

impl<const N: usize> Default for MountTable<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamespaceError {
    InvalidPath,
    AlreadyMounted,
    DuplicateTranslatorId,
    MountTableFull,
    NoTranslator,
    InvalidHandle,
    Translator(FsError),
}

fn is_canonical_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    if path == "/" {
        return true;
    }
    if path.ends_with('/') {
        return false;
    }
    path[1..]
        .split('/')
        .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn path_is_under(path: &str, mount: &str) -> bool {
    if mount == "/" {
        return true;
    }
    path == mount
        || path
            .strip_prefix(mount)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryTranslator {
        id: TranslatorId,
        body: &'static [u8],
    }

    impl FilesystemTranslator for MemoryTranslator {
        fn id(&self) -> TranslatorId {
            self.id
        }

        fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
            if relative_path == "file" {
                Ok(TranslatorNode {
                    object_id: self.id.0,
                    kind: NodeKind::File,
                })
            } else {
                Err(FsError::NotFound)
            }
        }

        fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError> {
            if object_id != self.id.0 {
                return Err(FsError::NotFound);
            }
            let offset = usize::try_from(offset).map_err(|_| FsError::Io)?;
            let Some(bytes) = self.body.get(offset..) else {
                return Ok(0);
            };
            let count = core::cmp::min(bytes.len(), output.len());
            output[..count].copy_from_slice(&bytes[..count]);
            Ok(count)
        }
    }

    #[test]
    fn routes_to_longest_mount_and_reads_by_object_handle() {
        let root = MemoryTranslator {
            id: TranslatorId(1),
            body: b"root",
        };
        let data = MemoryTranslator {
            id: TranslatorId(2),
            body: b"data",
        };
        let mut namespace = MountTable::<2>::new();
        namespace.mount("/", &root).unwrap();
        namespace.mount("/data", &data).unwrap();

        let handle = namespace.lookup("/data/file").unwrap();
        assert_eq!(handle.translator_id(), TranslatorId(2));
        let mut output = [0; 4];
        assert_eq!(namespace.read(handle, 0, &mut output), Ok(4));
        assert_eq!(&output, b"data");

        let root_handle = namespace.lookup("/file").unwrap();
        assert_eq!(root_handle.translator_id(), TranslatorId(1));
    }

    #[test]
    fn rejects_distinct_translators_with_the_same_identity() {
        let first = MemoryTranslator {
            id: TranslatorId(1),
            body: b"first",
        };
        let second = MemoryTranslator {
            id: TranslatorId(1),
            body: b"second",
        };
        let mut namespace = MountTable::<2>::new();
        namespace.mount("/first", &first).unwrap();
        assert_eq!(
            namespace.mount("/second", &second),
            Err(NamespaceError::DuplicateTranslatorId)
        );
    }

    #[test]
    fn rejects_traversal_and_non_boundary_prefix_matches() {
        let data = MemoryTranslator {
            id: TranslatorId(1),
            body: b"data",
        };
        let mut namespace = MountTable::<1>::new();
        namespace.mount("/data", &data).unwrap();
        assert_eq!(
            namespace.lookup("/data/../secret"),
            Err(NamespaceError::InvalidPath)
        );
        assert_eq!(
            namespace.lookup("/database/file"),
            Err(NamespaceError::NoTranslator)
        );
        assert_eq!(
            namespace.mount("/bad/", &data),
            Err(NamespaceError::InvalidPath)
        );
    }
}
