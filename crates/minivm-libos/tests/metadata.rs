use minivm_libos::{
    FilesystemTranslator, FsError, MemFs, MountTable, NamespaceError, NamespaceId, NodeKind,
    ObjectMetadata, RamFile, RamFs, TranslatorId, TranslatorNode,
};

struct BareTranslator;

impl FilesystemTranslator for BareTranslator {
    fn id(&self) -> TranslatorId {
        TranslatorId(30)
    }

    fn lookup(&self, _relative_path: &str) -> Result<TranslatorNode, FsError> {
        Ok(TranslatorNode {
            object_id: 0,
            kind: NodeKind::Directory,
        })
    }

    fn read(&self, _object_id: u64, _offset: u64, _output: &mut [u8]) -> Result<usize, FsError> {
        Err(FsError::Unsupported)
    }
}

#[test]
fn ramfs_reports_size_and_default_modes_that_follow_writes() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(1), "file", &mut storage, b"abc").expect("valid filesystem");
    assert_eq!(
        fs.metadata(0),
        Ok(ObjectMetadata {
            size: 0,
            mode: 0o755,
            modified: 0
        }),
        "the root directory should report a traversable mode and no size"
    );
    assert_eq!(
        fs.metadata(1),
        Ok(ObjectMetadata {
            size: 3,
            mode: 0o644,
            modified: 0
        }),
        "a file should report its length and the default mode"
    );
    assert_eq!(fs.write(1, 0, b"abcdef"), Ok(6));
    assert_eq!(
        fs.metadata(1).expect("file metadata").size,
        6,
        "metadata should track the logical length after a write"
    );
    assert_eq!(
        fs.metadata(2),
        Err(FsError::NotFound),
        "an object beyond the file array should be unknown"
    );
}

#[test]
fn ramfs_retains_the_mode_given_to_each_file() {
    let mut first = [0; 4];
    let mut second = [0; 4];
    let files = [
        RamFile::new("locked", &mut first, b"x")
            .expect("valid file")
            .with_mode(0o000)
            .expect("zero is a valid mode"),
        RamFile::new("script", &mut second, b"y")
            .expect("valid file")
            .with_mode(0o755)
            .expect("0o755 is a valid mode"),
    ];
    let fs = RamFs::from_files(TranslatorId(2), files).expect("distinct names");
    assert_eq!(fs.metadata(1).expect("first file").mode, 0o000);
    assert_eq!(fs.metadata(2).expect("second file").mode, 0o755);
}

#[test]
fn ramfile_rejects_modes_with_bits_outside_the_permission_mask() {
    let mut storage = [0; 1];
    let file = RamFile::new("file", &mut storage, b"").expect("valid file");
    assert_eq!(
        file.with_mode(0o1000).err(),
        Some(FsError::Io),
        "file-type or special bits are not permission bits"
    );
}

#[test]
fn ramfile_debug_output_names_the_mode() {
    let mut storage = [0; 1];
    let file = RamFile::new("file", &mut storage, b"")
        .expect("valid file")
        .with_mode(0o600)
        .expect("valid mode");
    assert!(
        format!("{file:?}").contains("0o600"),
        "debug output should show the configured mode in octal"
    );
}

#[test]
fn memfs_reports_read_only_modes_and_content_length() {
    let fs = MemFs::new(TranslatorId(3), "message", b"hello").expect("valid filesystem");
    assert_eq!(
        fs.metadata(0),
        Ok(ObjectMetadata {
            size: 0,
            mode: 0o555,
            modified: 0
        })
    );
    assert_eq!(
        fs.metadata(1),
        Ok(ObjectMetadata {
            size: 5,
            mode: 0o444,
            modified: 0
        })
    );
    assert_eq!(fs.metadata(2), Err(FsError::NotFound));
}

#[test]
fn mount_table_routes_metadata_and_rejects_foreign_or_unsupported_handles() {
    let fs = MemFs::new(TranslatorId(4), "message", b"hello").expect("valid filesystem");
    let bare = BareTranslator;
    let mut mounts = MountTable::<2>::new();
    mounts.mount("/data", &fs).expect("memfs mounts");
    mounts
        .mount("/bare", &bare)
        .expect("bare translator mounts");
    let file = mounts.lookup("/data/message").expect("file resolves");
    assert_eq!(
        mounts.metadata(file).expect("file metadata").size,
        5,
        "the mount table should forward metadata to the owning translator"
    );
    let unsupported = mounts.lookup("/bare").expect("bare root resolves");
    assert_eq!(
        mounts.metadata(unsupported),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without metadata should report it as unsupported"
    );
    let mut other = MountTable::<1>::with_id(NamespaceId(7));
    other.mount("/", &fs).expect("memfs mounts elsewhere");
    assert_eq!(
        other.metadata(file),
        Err(NamespaceError::InvalidHandle),
        "a handle from another namespace must be rejected"
    );
}
