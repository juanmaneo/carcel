//! Hurd-inspired mount namespace and filesystem translator routing.
//!
//! The namespace chooses which server owns a path. The server owns path lookup
//! and object semantics; handles then address objects by identity, not by path.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TranslatorId(pub u64);

/// Identifier distinguishing one mount namespace from another.
///
/// Callers that share a translator across multiple [`MountTable`] instances
/// must assign distinct `NamespaceId` values so handles cannot be replayed
/// across tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceId(pub u64);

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

/// Kind of object requested through a child-creation operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateKind {
    /// Create a regular file.
    File,
    /// Create a directory.
    Directory,
}

/// Kind of directory entry requested for removal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnlinkKind {
    /// Remove a non-directory entry, including a file, symlink, or device node.
    File,
    /// Remove a directory entry, subject to the translator's empty-directory rules.
    Directory,
}

/// Size, permission bits, and logical modification time a translator reports for an object.
///
/// The namespace does not interpret the mode;
/// [`FileDescriptorTable::open`](crate::FileDescriptorTable::open) enforces its owner read and
/// write bits when a descriptor is opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectMetadata {
    /// Length in bytes of a file's contents or a symlink's target; zero for directories.
    pub size: u64,
    /// POSIX permission bits (`0o000..=0o777`) without file-type bits.
    pub mode: u16,
    /// Caller-supplied logical tick of the last content or explicit time change.
    ///
    /// The libOS has no clock, so the unit is whatever the embedder chooses; translators
    /// without time tracking report zero.
    pub modified: u64,
}

/// One entry returned by a filesystem translator's directory enumeration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryEntry<'a> {
    /// Name of the entry, borrowed from the owning translator.
    pub name: &'a str,
    /// Translator-local identity of the entry's object.
    pub object_id: u64,
    /// Kind of the referenced object.
    pub kind: NodeKind,
    /// Cursor to pass when requesting the next entry.
    pub next_cursor: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    PermissionDenied,
    NotDirectory,
    IsDirectory,
    /// The requested symlink operation targeted a non-symlink object.
    NotSymlink,
    Io,
    Unsupported,
}

/// A filesystem server / translator. Paths passed to `lookup` are relative to
/// the mount root; returned object IDs remain owned by that translator.
pub trait FilesystemTranslator {
    /// Return this translator's stable identity.
    ///
    /// A mount table snapshots the returned ID when the translator is mounted.
    fn id(&self) -> TranslatorId;

    /// Resolve a path relative to the mount root.
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the path cannot be resolved.
    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError>;

    /// Resolve one child name relative to a translator-owned directory object.
    ///
    /// Translators that do not support handle-relative lookup reject requests with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the child cannot be resolved.
    fn lookup_at(&self, _directory_id: u64, _name: &str) -> Result<TranslatorNode, FsError> {
        Err(FsError::Unsupported)
    }

    /// Return a symlink's target text without resolving or following it.
    ///
    /// Translators that do not support symlink reads reject requests with
    /// [`FsError::Unsupported`]. The returned text is not a host path capability.
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the target cannot be read.
    fn read_link(&self, _object_id: u64) -> Result<&str, FsError> {
        Err(FsError::Unsupported)
    }

    /// Create a child object relative to a translator-owned directory object.
    ///
    /// Translators that do not support child creation reject requests with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object cannot be created.
    fn create_at(
        &self,
        _directory_id: u64,
        _name: &str,
        _kind: CreateKind,
    ) -> Result<TranslatorNode, FsError> {
        Err(FsError::Unsupported)
    }

    /// Remove one child entry relative to a translator-owned directory object.
    ///
    /// Translators that do not support removal reject requests with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the entry cannot be removed.
    fn unlink_at(&self, _directory_id: u64, _name: &str, _kind: UnlinkKind) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Create a hard link to an object in a translator-owned directory.
    ///
    /// Translators that do not support hard links reject requests with
    /// [`FsError::Unsupported`]. Target-kind and filesystem-specific link rules remain
    /// the translator's responsibility.
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the link cannot be created.
    fn link_at(&self, _object_id: u64, _directory_id: u64, _name: &str) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Rename one child entry between translator-owned directory objects.
    ///
    /// Translators that do not support rename reject requests with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the entry cannot be renamed.
    fn rename_at(
        &self,
        _old_directory_id: u64,
        _old_name: &str,
        _new_directory_id: u64,
        _new_name: &str,
    ) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Return the size and permission bits of a translator-local object.
    ///
    /// Translators that do not track metadata reject requests with [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object is unknown or its metadata
    /// cannot be read.
    fn metadata(&self, _object_id: u64) -> Result<ObjectMetadata, FsError> {
        Err(FsError::Unsupported)
    }

    /// Replace the permission bits of a translator-local object.
    ///
    /// `mode` holds POSIX permission bits (`0o000..=0o777`). Translators that do not support
    /// mode changes reject requests with [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object is unknown, immutable, or
    /// `mode` has bits outside the permission mask.
    fn set_mode(&self, _object_id: u64, _mode: u16) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Set the logical modification tick of a translator-local object.
    ///
    /// Translators that do not track modification times reject requests with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object is unknown or immutable.
    fn set_modified(&self, _object_id: u64, _tick: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Read bytes from a translator-local object at the given offset.
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object cannot be read.
    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError>;

    /// Write bytes to a translator-local object at the given offset.
    ///
    /// Translators that do not support writes reject them with [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object cannot be written.
    fn write(&self, _object_id: u64, _offset: u64, _input: &[u8]) -> Result<usize, FsError> {
        Err(FsError::Unsupported)
    }

    /// Set the logical length of a regular file.
    ///
    /// Translators that do not support resizing reject the request with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object cannot be resized.
    fn set_len(&self, _object_id: u64, _length: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Return the directory entry at `cursor`, with zero identifying the first entry.
    ///
    /// The caller passes the returned entry's `next_cursor` to request the next one.
    /// Translators that do not support enumeration reject requests with
    /// [`FsError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns the translator's filesystem error when the object cannot be enumerated.
    fn read_dir(
        &self,
        _object_id: u64,
        _cursor: u64,
    ) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        Err(FsError::Unsupported)
    }
}

/// A stable reference to an object owned by a specific filesystem translator instance
/// and mount namespace.
///
/// The lifetime and namespace identifier tie the handle to both the translator
/// instance and the [`MountTable`] that created it, so neither a different
/// translator with a colliding [`TranslatorId`] nor another table mounting the
/// same translator under a different [`NamespaceId`] can consume it.
#[derive(Clone, Copy)]
pub struct FsHandle<'a> {
    translator: &'a dyn FilesystemTranslator,
    translator_id: TranslatorId,
    namespace_id: NamespaceId,
    object_id: u64,
    kind: NodeKind,
}

impl core::fmt::Debug for FsHandle<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("FsHandle")
            .field("translator_id", &self.translator_id)
            .field("namespace_id", &self.namespace_id)
            .field("object_id", &self.object_id)
            .field("kind", &self.kind)
            .finish()
    }
}

impl PartialEq for FsHandle<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.translator, other.translator)
            && self.translator_id == other.translator_id
            && self.namespace_id == other.namespace_id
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

    /// Return the namespace identifier that issued this handle.
    #[must_use]
    pub const fn namespace_id(self) -> NamespaceId {
        self.namespace_id
    }
}

#[derive(Clone, Copy)]
struct Mount<'a> {
    path: &'a str,
    translator: &'a dyn FilesystemTranslator,
    translator_id: TranslatorId,
}

/// Fixed-capacity mount namespace. Mounts route absolute virtual paths to
/// independent filesystem servers; the longest component-boundary prefix wins.
pub struct MountTable<'a, const N: usize> {
    namespace_id: NamespaceId,
    mounts: [Option<Mount<'a>>; N],
    length: usize,
}

impl<'a, const N: usize> MountTable<'a, N> {
    /// Create a mount table with the default namespace identifier (`NamespaceId(0)`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_id(NamespaceId(0))
    }

    /// Create a mount table bound to a specific namespace identifier.
    ///
    /// Callers that share a translator across multiple mount tables must assign
    /// distinct [`NamespaceId`] values so handles cannot be replayed across
    /// namespaces.
    #[must_use]
    pub fn with_id(namespace_id: NamespaceId) -> Self {
        Self {
            namespace_id,
            mounts: [None; N],
            length: 0,
        }
    }

    /// Return the namespace identifier this mount table belongs to.
    #[must_use]
    pub const fn id(&self) -> NamespaceId {
        self.namespace_id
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
        let translator_id = translator.id();
        if self.mounts[..self.length].iter().flatten().any(|mount| {
            mount.translator_id == translator_id && !core::ptr::eq(mount.translator, translator)
        }) {
            return Err(NamespaceError::DuplicateTranslatorId);
        }
        let slot = self
            .mounts
            .get_mut(self.length)
            .ok_or(NamespaceError::MountTableFull)?;
        *slot = Some(Mount {
            path,
            translator,
            translator_id,
        });
        // `get_mut` found the slot, so `length` is below `N` and incrementing it cannot overflow.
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
            translator_id: mount.translator_id,
            namespace_id: self.namespace_id,
            object_id: node.object_id,
            kind: node.kind,
        })
    }

    /// Resolve one child name relative to a directory handle.
    ///
    /// Names must be a single non-empty component other than `.` or `..`. Handles
    /// whose translator is not mounted in this table are rejected. If a nested mount
    /// could be bypassed because the handle does not retain its virtual path, the operation
    /// fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::InvalidPath`] for an invalid child name,
    /// [`NamespaceError::Translator`] for a non-directory handle or translator error,
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table, and
    /// [`NamespaceError::MountBoundary`] when this operation could bypass a nested mount.
    pub fn lookup_at(
        &self,
        directory: FsHandle<'_>,
        name: &str,
    ) -> Result<FsHandle<'a>, NamespaceError> {
        if directory.kind != NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::NotDirectory));
        }
        if !is_canonical_component(name) {
            return Err(NamespaceError::InvalidPath);
        }
        let mount = self.resolve_mount(directory)?;
        if self.has_mounted_descendant(mount.translator) {
            return Err(NamespaceError::MountBoundary);
        }
        let node = mount
            .translator
            .lookup_at(directory.object_id, name)
            .map_err(NamespaceError::Translator)?;
        Ok(FsHandle {
            translator: mount.translator,
            translator_id: mount.translator_id,
            namespace_id: self.namespace_id,
            object_id: node.object_id,
            kind: node.kind,
        })
    }

    /// Return a symlink target without following or interpreting it.
    ///
    /// Callers must not treat the returned target as a host path; any future target
    /// resolution must go through the virtual namespace's path policy.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for non-symlink handles or translator
    /// errors, and [`NamespaceError::InvalidHandle`] for a handle not owned by this table.
    pub fn read_link(&self, handle: FsHandle<'_>) -> Result<&str, NamespaceError> {
        if handle.kind != NodeKind::Symlink {
            return Err(NamespaceError::Translator(FsError::NotSymlink));
        }
        let mount = self.resolve_mount(handle)?;
        mount
            .translator
            .read_link(handle.object_id)
            .map_err(NamespaceError::Translator)
    }

    /// Create a child object relative to a directory handle.
    ///
    /// The name must be one canonical component. Handles not owned by this table,
    /// non-directory parents, unsupported translator operations, and operations that
    /// could bypass a nested mount are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::InvalidPath`] for an invalid child name,
    /// [`NamespaceError::Translator`] for a non-directory handle or translator error,
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table, and
    /// [`NamespaceError::MountBoundary`] when this operation could bypass a nested mount.
    pub fn create_at(
        &self,
        directory: FsHandle<'_>,
        name: &str,
        kind: CreateKind,
    ) -> Result<FsHandle<'a>, NamespaceError> {
        if directory.kind != NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::NotDirectory));
        }
        if !is_canonical_component(name) {
            return Err(NamespaceError::InvalidPath);
        }
        let mount = self.resolve_mount(directory)?;
        if self.has_mounted_descendant(mount.translator) {
            return Err(NamespaceError::MountBoundary);
        }
        let node = mount
            .translator
            .create_at(directory.object_id, name, kind)
            .map_err(NamespaceError::Translator)?;
        let expected_kind = match kind {
            CreateKind::File => NodeKind::File,
            CreateKind::Directory => NodeKind::Directory,
        };
        if node.kind != expected_kind {
            return Err(NamespaceError::UnexpectedNodeKind);
        }
        Ok(FsHandle {
            translator: mount.translator,
            translator_id: mount.translator_id,
            namespace_id: self.namespace_id,
            object_id: node.object_id,
            kind: node.kind,
        })
    }

    /// Remove a child entry relative to a directory handle.
    ///
    /// The name must be one canonical component. Handles not owned by this table,
    /// non-directory parents, unsupported translator operations, and operations that
    /// could bypass a nested mount are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::InvalidPath`] for an invalid child name,
    /// [`NamespaceError::Translator`] for a non-directory parent or translator error,
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table, and
    /// [`NamespaceError::MountBoundary`] when this operation could bypass a nested mount.
    pub fn unlink_at(
        &self,
        directory: FsHandle<'_>,
        name: &str,
        kind: UnlinkKind,
    ) -> Result<(), NamespaceError> {
        if directory.kind != NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::NotDirectory));
        }
        if !is_canonical_component(name) {
            return Err(NamespaceError::InvalidPath);
        }
        let mount = self.resolve_mount(directory)?;
        if self.has_mounted_descendant(mount.translator) {
            return Err(NamespaceError::MountBoundary);
        }
        mount
            .translator
            .unlink_at(directory.object_id, name, kind)
            .map_err(NamespaceError::Translator)
    }

    /// Create a hard link to an object relative to a directory handle.
    ///
    /// The name must be one canonical component. Cross-translator links are rejected;
    /// target-kind and filesystem-specific hard-link rules are delegated to the translator.
    /// The operation fails closed if the destination handle could bypass a nested mount.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::InvalidPath`] for an invalid child name,
    /// [`NamespaceError::Translator`] for a non-directory parent or translator error,
    /// [`NamespaceError::InvalidHandle`] for an unowned handle,
    /// [`NamespaceError::CrossTranslator`] when the source and parent use different translators,
    /// and [`NamespaceError::MountBoundary`] when the destination could bypass a nested mount.
    pub fn link_at(
        &self,
        source: FsHandle<'_>,
        directory: FsHandle<'_>,
        name: &str,
    ) -> Result<(), NamespaceError> {
        if directory.kind != NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::NotDirectory));
        }
        if !is_canonical_component(name) {
            return Err(NamespaceError::InvalidPath);
        }
        let source_mount = self.resolve_mount(source)?;
        let directory_mount = self.resolve_mount(directory)?;
        if !core::ptr::eq(source_mount.translator, directory_mount.translator) {
            return Err(NamespaceError::CrossTranslator);
        }
        if self.has_mounted_descendant(directory_mount.translator) {
            return Err(NamespaceError::MountBoundary);
        }
        source_mount
            .translator
            .link_at(source.object_id, directory.object_id, name)
            .map_err(NamespaceError::Translator)
    }

    /// Rename a child entry between directory handles owned by one translator.
    ///
    /// Both names must be canonical components. Cross-translator rename is rejected
    /// because this layer cannot make it atomic. Renames fail closed when either directory
    /// handle could bypass a nested mount because handles do not retain their virtual paths.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::InvalidPath`] for an invalid name,
    /// [`NamespaceError::Translator`] for a non-directory parent or translator error,
    /// [`NamespaceError::InvalidHandle`] for an unowned handle,
    /// [`NamespaceError::CrossTranslator`] when the handles belong to different translators,
    /// and [`NamespaceError::MountBoundary`] when either directory could bypass a nested mount.
    pub fn rename_at(
        &self,
        old_directory: FsHandle<'_>,
        old_name: &str,
        new_directory: FsHandle<'_>,
        new_name: &str,
    ) -> Result<(), NamespaceError> {
        if old_directory.kind != NodeKind::Directory || new_directory.kind != NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::NotDirectory));
        }
        if !is_canonical_component(old_name) || !is_canonical_component(new_name) {
            return Err(NamespaceError::InvalidPath);
        }
        let old_mount = self.resolve_mount(old_directory)?;
        let new_mount = self.resolve_mount(new_directory)?;
        if !core::ptr::eq(old_mount.translator, new_mount.translator) {
            return Err(NamespaceError::CrossTranslator);
        }
        if self.has_mounted_descendant(old_mount.translator) {
            return Err(NamespaceError::MountBoundary);
        }
        old_mount
            .translator
            .rename_at(
                old_directory.object_id,
                old_name,
                new_directory.object_id,
                new_name,
            )
            .map_err(NamespaceError::Translator)
    }

    /// Return the size and permission bits of an object handle of any kind.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for translator errors, including
    /// [`FsError::Unsupported`] when the translator tracks no metadata, and
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table.
    pub fn metadata(&self, handle: FsHandle<'_>) -> Result<ObjectMetadata, NamespaceError> {
        let mount = self.resolve_mount(handle)?;
        mount
            .translator
            .metadata(handle.object_id)
            .map_err(NamespaceError::Translator)
    }

    /// Replace the permission bits of an object handle of any kind.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for translator errors, including
    /// [`FsError::Unsupported`] when the translator has no mutable modes, and
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table.
    pub fn set_mode(&self, handle: FsHandle<'_>, mode: u16) -> Result<(), NamespaceError> {
        let mount = self.resolve_mount(handle)?;
        mount
            .translator
            .set_mode(handle.object_id, mode)
            .map_err(NamespaceError::Translator)
    }

    /// Set the logical modification tick of an object handle of any kind.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for translator errors, including
    /// [`FsError::Unsupported`] when the translator tracks no times, and
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table.
    pub fn set_modified(&self, handle: FsHandle<'_>, tick: u64) -> Result<(), NamespaceError> {
        let mount = self.resolve_mount(handle)?;
        mount
            .translator
            .set_modified(handle.object_id, tick)
            .map_err(NamespaceError::Translator)
    }

    /// Read bytes from a regular-file handle.
    ///
    /// Symlink targets use [`Self::read_link`]. Device nodes and other non-file kinds
    /// are rejected until they have explicit operations.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for non-file kinds or translator errors,
    /// [`NamespaceError::InvalidIoCount`] if the translator reports more bytes than the
    /// output buffer can hold, and [`NamespaceError::InvalidHandle`] for a handle not
    /// owned by this table.
    pub fn read(
        &self,
        handle: FsHandle<'_>,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, NamespaceError> {
        match handle.kind {
            NodeKind::File => {}
            NodeKind::Directory => {
                return Err(NamespaceError::Translator(FsError::IsDirectory));
            }
            NodeKind::Symlink | NodeKind::Device => {
                return Err(NamespaceError::Translator(FsError::Unsupported));
            }
        }
        let mount = self.resolve_mount(handle)?;
        let bytes_read = mount
            .translator
            .read(handle.object_id, offset, output)
            .map_err(NamespaceError::Translator)?;
        if bytes_read > output.len() {
            return Err(NamespaceError::InvalidIoCount);
        }
        Ok(bytes_read)
    }

    /// Write bytes to a regular-file handle previously resolved through this mount table.
    ///
    /// Symlink targets use [`Self::read_link`]. Device nodes and other non-file kinds
    /// are rejected until they have explicit operations. Handles owned by translators
    /// outside this table are also rejected before the translator is called.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for non-file kinds or translator errors,
    /// [`NamespaceError::InvalidIoCount`] if the translator reports more bytes than the
    /// input buffer contains, and [`NamespaceError::InvalidHandle`] for a handle not
    /// owned by this table.
    pub fn write(
        &self,
        handle: FsHandle<'_>,
        offset: u64,
        input: &[u8],
    ) -> Result<usize, NamespaceError> {
        match handle.kind {
            NodeKind::File => {}
            NodeKind::Directory => {
                return Err(NamespaceError::Translator(FsError::IsDirectory));
            }
            NodeKind::Symlink | NodeKind::Device => {
                return Err(NamespaceError::Translator(FsError::Unsupported));
            }
        }
        let mount = self.resolve_mount(handle)?;
        let bytes_written = mount
            .translator
            .write(handle.object_id, offset, input)
            .map_err(NamespaceError::Translator)?;
        if bytes_written > input.len() {
            return Err(NamespaceError::InvalidIoCount);
        }
        Ok(bytes_written)
    }

    /// Set the logical length of a regular-file handle previously resolved through this mount table.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for non-file kinds or translator errors, and
    /// [`NamespaceError::InvalidHandle`] for a handle not owned by this table.
    pub fn set_len(&self, handle: FsHandle<'_>, length: u64) -> Result<(), NamespaceError> {
        match handle.kind {
            NodeKind::File => {}
            NodeKind::Directory => {
                return Err(NamespaceError::Translator(FsError::IsDirectory));
            }
            NodeKind::Symlink | NodeKind::Device => {
                return Err(NamespaceError::Translator(FsError::Unsupported));
            }
        }
        let mount = self.resolve_mount(handle)?;
        mount
            .translator
            .set_len(handle.object_id, length)
            .map_err(NamespaceError::Translator)
    }

    /// Return a translator-owned directory entry using an object handle.
    ///
    /// A directory handle is required. Start with cursor `0`, then pass each returned
    /// entry's `next_cursor` to continue. `Ok(None)` means enumeration is complete. The
    /// operation fails closed if an unknown nested-mount boundary could be bypassed.
    ///
    /// # Errors
    ///
    /// Returns [`NamespaceError::Translator`] for non-directory handles or translator
    /// errors, [`NamespaceError::InvalidHandle`] for a handle not owned by this table,
    /// [`NamespaceError::InvalidDirectoryEntry`] when the translator returns a name that
    /// is not one canonical path component, and [`NamespaceError::MountBoundary`] when
    /// enumeration could bypass a nested mount.
    pub fn read_dir(
        &self,
        handle: FsHandle<'_>,
        cursor: u64,
    ) -> Result<Option<DirectoryEntry<'_>>, NamespaceError> {
        if handle.kind != NodeKind::Directory {
            return Err(NamespaceError::Translator(FsError::NotDirectory));
        }
        let mount = self.resolve_mount(handle)?;
        if self.has_mounted_descendant(mount.translator) {
            return Err(NamespaceError::MountBoundary);
        }
        let entry = mount
            .translator
            .read_dir(handle.object_id, cursor)
            .map_err(NamespaceError::Translator)?;
        if entry.is_some_and(|entry| !is_canonical_component(entry.name)) {
            return Err(NamespaceError::InvalidDirectoryEntry);
        }
        Ok(entry)
    }

    fn resolve_mount(&self, handle: FsHandle<'_>) -> Result<Mount<'a>, NamespaceError> {
        if handle.namespace_id != self.namespace_id {
            return Err(NamespaceError::InvalidHandle);
        }
        self.mounts[..self.length]
            .iter()
            .flatten()
            .copied()
            .find(|mount| core::ptr::eq(mount.translator, handle.translator))
            .ok_or(NamespaceError::InvalidHandle)
    }

    fn has_mounted_descendant(&self, translator: &dyn FilesystemTranslator) -> bool {
        // Handles lack mount-path identity, so nested aliases of this translator are ambiguous too.
        self.mounts[..self.length].iter().flatten().any(|ancestor| {
            core::ptr::eq(ancestor.translator, translator)
                && self.mounts[..self.length]
                    .iter()
                    .flatten()
                    .any(|candidate| {
                        candidate.path != ancestor.path
                            && path_is_under(candidate.path, ancestor.path)
                    })
        })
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
    /// The operation would cross translator boundaries and cannot be atomic here.
    CrossTranslator,
    /// The operation could bypass a nested mount because the handle has no virtual path.
    MountBoundary,
    /// A translator returned an object kind different from the requested kind.
    UnexpectedNodeKind,
    /// A translator reported more I/O bytes than the supplied buffer can hold.
    InvalidIoCount,
    /// A translator returned a directory entry name that is not one safe component.
    InvalidDirectoryEntry,
    Translator(FsError),
}

fn is_canonical_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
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
    path[1..].split('/').all(is_canonical_component)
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
