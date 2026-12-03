use minivm_libos::{
    FileAccess, FileDescriptorTable, FilesystemTranslator, FsError, MountTable, NodeKind, RamFs,
    SeekFrom, TranslatorId,
};

#[test]
fn ramfs_writes_partial_data_and_zero_fills_gaps() {
    let mut storage = [0xff; 6];
    let fs = RamFs::new(TranslatorId(1), "file", &mut storage, b"hi")
        .expect("valid writable filesystem");

    assert_eq!(fs.write(1, 4, b"world"), Ok(2));
    let mut output = [0; 8];
    assert_eq!(fs.read(1, 0, &mut output), Ok(6));
    assert_eq!(&output[..6], b"hi\0\0wo");
    assert_eq!(fs.write(1, 6, b"!"), Ok(0));
    assert_eq!(fs.read(1, u64::MAX, &mut output), Ok(0));
}

#[test]
fn ramfs_routes_descriptor_io_to_caller_backed_storage() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(2), "data", &mut storage, b"seed")
        .expect("valid writable filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("filesystem mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let descriptor = descriptors
        .open(&mounts, "/data", FileAccess::ReadWrite)
        .expect("file opens");

    assert_eq!(descriptors.write(&mounts, descriptor, b"new"), Ok(3));
    assert_eq!(descriptors.seek(descriptor, SeekFrom::Start(0)), Ok(0));
    let mut output = [0; 4];
    assert_eq!(descriptors.read(&mounts, descriptor, &mut output), Ok(4));
    assert_eq!(&output, b"newd");
    descriptors
        .close(descriptor)
        .expect("descriptor closes cleanly");
}

#[test]
fn ramfs_rejects_invalid_inputs_and_non_file_operations() {
    let mut storage = [0; 2];
    assert_eq!(
        RamFs::new(TranslatorId(3), "../escape", &mut storage, b"x").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFs::new(TranslatorId(3), "file", &mut storage, b"too long").err(),
        Some(FsError::Io)
    );
    let fs =
        RamFs::new(TranslatorId(4), "file", &mut storage, b"x").expect("valid writable filesystem");

    assert_eq!(
        fs.lookup("").expect("root is visible").kind,
        NodeKind::Directory
    );
    assert_eq!(fs.lookup("missing"), Err(FsError::NotFound));
    assert_eq!(
        fs.lookup_at(0, "file").expect("root child is visible").kind,
        NodeKind::File
    );
    assert_eq!(fs.lookup_at(1, "file"), Err(FsError::NotDirectory));
    assert_eq!(fs.read(0, 0, &mut [0; 1]), Err(FsError::IsDirectory));
    assert_eq!(fs.read(2, 0, &mut [0; 1]), Err(FsError::NotFound));
    assert_eq!(fs.read(1, 0, &mut []), Ok(0));
    assert_eq!(fs.write(0, 0, b"x"), Err(FsError::IsDirectory));
    assert_eq!(fs.write(2, 0, b"x"), Err(FsError::NotFound));
    assert_eq!(fs.write(1, 0, &[]), Ok(0));
    assert_eq!(fs.read_dir(1, 0), Err(FsError::NotDirectory));
    assert_eq!(fs.read_dir(0, 2), Err(FsError::Io));
    let entry = fs
        .read_dir(0, 0)
        .expect("root enumeration succeeds")
        .expect("file is listed");
    assert_eq!(entry.name, "file");
    assert_eq!(entry.kind, NodeKind::File);
    assert_eq!(entry.next_cursor, 1);
    assert_eq!(fs.read_dir(0, entry.next_cursor), Ok(None));
    assert_eq!(
        fs.lookup("file").expect("file is visible").kind,
        NodeKind::File
    );
    assert_eq!(
        fs.lookup("file").expect("file is visible").kind,
        NodeKind::File
    );
}
