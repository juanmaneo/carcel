use minivm_libos::{
    DescriptorError, FileAccess, FileDescriptorTable, FilesystemTranslator, FsError, MemFs,
    MountTable, NamespaceError, NamespaceId, NodeKind, RamFs, SeekFrom, TranslatorId,
    TranslatorNode,
};

struct SpecialObjects;

impl FilesystemTranslator for SpecialObjects {
    fn id(&self) -> TranslatorId {
        TranslatorId(3)
    }

    fn lookup(&self, path: &str) -> Result<TranslatorNode, FsError> {
        match path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "link" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::Symlink,
            }),
            "device" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::Device,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, _object_id: u64, _offset: u64, _output: &mut [u8]) -> Result<usize, FsError> {
        Err(FsError::Unsupported)
    }
}

#[test]
fn descriptor_resize_shrinks_and_zero_fills_growth_without_changing_offset() {
    let mut storage = [0xff; 8];
    let fs = RamFs::new(TranslatorId(1), "file", &mut storage, b"abcdef")
        .expect("valid writable filesystem");
    assert_eq!(fs.set_len(0, 0), Err(FsError::IsDirectory));
    assert_eq!(fs.set_len(99, 0), Err(FsError::NotFound));
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("filesystem mounts");
    let mut foreign_mounts = MountTable::<1>::with_id(NamespaceId(9));
    foreign_mounts
        .mount("/", &fs)
        .expect("second namespace mounts the filesystem");
    let foreign_handle = foreign_mounts
        .lookup("/file")
        .expect("file resolves in the second namespace");
    assert_eq!(
        mounts.set_len(foreign_handle, 1),
        Err(NamespaceError::InvalidHandle),
        "handles from another namespace must be rejected"
    );
    let mut descriptors = FileDescriptorTable::<1>::new();
    let descriptor = descriptors
        .open(&mounts, "/file", FileAccess::ReadWrite)
        .expect("file opens");

    descriptors
        .seek(descriptor, SeekFrom::Start(2))
        .expect("descriptor offset updates");
    descriptors
        .set_len(&mounts, descriptor, 3)
        .expect("file shrinks");
    assert_eq!(
        descriptors.seek(descriptor, SeekFrom::Current(0)),
        Ok(2),
        "resizing preserves the descriptor offset"
    );
    descriptors
        .set_len(&mounts, descriptor, 6)
        .expect("file grows within its capacity");
    let mut output = [0xff; 4];
    assert_eq!(descriptors.read(&mounts, descriptor, &mut output), Ok(4));
    assert_eq!(
        &output, b"c\0\0\0",
        "regrown bytes must not expose old data"
    );
    assert_eq!(
        descriptors.set_len(&mounts, descriptor, 9),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::Io
        ))),
        "resize beyond fixed storage must fail"
    );
    descriptors
        .seek(descriptor, SeekFrom::Start(0))
        .expect("descriptor offset resets");
    let mut remaining = [0xff; 8];
    assert_eq!(descriptors.read(&mounts, descriptor, &mut remaining), Ok(6));
    assert_eq!(&remaining[..6], b"abc\0\0\0");
}

#[test]
fn descriptor_resize_requires_write_access_before_translator_call() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(2), "file", &mut storage, b"keep")
        .expect("valid writable filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("filesystem mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let descriptor = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("file opens read-only");

    assert_eq!(
        descriptors.set_len(&mounts, descriptor, 0),
        Err(DescriptorError::PermissionDenied),
        "read-only descriptors cannot resize files"
    );
    descriptors
        .seek(descriptor, SeekFrom::Start(0))
        .expect("descriptor offset resets");
    let mut output = [0; 4];
    assert_eq!(descriptors.read(&mounts, descriptor, &mut output), Ok(4));
    assert_eq!(
        &output, b"keep",
        "denied resize must leave the file unchanged"
    );
}

#[test]
fn read_only_translators_reject_resize_through_the_namespace() {
    let fs = MemFs::new(TranslatorId(5), "file", b"fixed").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("filesystem mounts");
    let file = mounts.lookup("/file").expect("file resolves");
    assert_eq!(
        mounts.set_len(file, 0),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "the default translator resize must fail even without a descriptor mode check"
    );
    assert_eq!(fs.metadata(1).expect("file metadata").size, 5);
}

#[test]
fn resize_rejects_unsupported_objects_and_invalid_descriptors() {
    let fs = MemFs::new(TranslatorId(4), "file", b"fixed").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("filesystem mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let mut other_descriptors = FileDescriptorTable::<1>::new();
    let foreign_descriptor = other_descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("file opens in another descriptor table");
    assert_eq!(
        descriptors.set_len(&mounts, foreign_descriptor, 0),
        Err(DescriptorError::InvalidDescriptor),
        "descriptors from another table must not be accepted"
    );
    assert_eq!(
        descriptors.open(&mounts, "/file", FileAccess::WriteOnly),
        Err(DescriptorError::PermissionDenied),
        "a read-only mode refuses a resize-capable open before any resize is attempted"
    );

    let special = SpecialObjects;
    let mut special_mounts = MountTable::<1>::new();
    special_mounts
        .mount("/", &special)
        .expect("special translator mounts");
    let directory = special_mounts.lookup("/").expect("root resolves");
    let symlink = special_mounts.lookup("/link").expect("symlink resolves");
    let device = special_mounts.lookup("/device").expect("device resolves");
    assert_eq!(
        special_mounts.set_len(directory, 0),
        Err(NamespaceError::Translator(FsError::IsDirectory))
    );
    assert_eq!(
        special_mounts.set_len(symlink, 0),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        special_mounts.set_len(device, 0),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
}
