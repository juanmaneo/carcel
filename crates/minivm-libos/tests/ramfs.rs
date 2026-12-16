use minivm_libos::{
    FileAccess, FileDescriptorTable, FilesystemTranslator, FsError, MountTable, NodeKind, RamFile,
    RamFs, SeekFrom, TranslatorId,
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

#[test]
fn ramfs_supports_multiple_caller_backed_root_files() {
    let mut alpha_storage = [0xff; 8];
    let mut beta_storage = [0xff; 8];
    let files = [
        RamFile::new("alpha", &mut alpha_storage, b"A")
            .expect("first root file descriptor is valid"),
        RamFile::new("beta", &mut beta_storage, b"B")
            .expect("second root file descriptor is valid"),
    ];
    let fs = RamFs::from_files(TranslatorId(5), files)
        .expect("unique root file names construct a filesystem");

    assert_eq!(fs.lookup("alpha").expect("alpha is visible").object_id, 1);
    assert_eq!(fs.lookup("beta").expect("beta is visible").object_id, 2);
    let mut alpha = [0; 1];
    assert_eq!(fs.read(1, 0, &mut alpha), Ok(1));
    assert_eq!(alpha, *b"A");
    assert_eq!(fs.write(2, 3, b"Z"), Ok(1));
    let mut beta = [0; 4];
    assert_eq!(fs.read(2, 0, &mut beta), Ok(4));
    assert_eq!(&beta, b"B\0\0Z");
    fs.set_len(2, 1).expect("file shrinks to requested length");
    fs.set_len(2, 4).expect("file grows to requested length");
    assert_eq!(fs.read(2, 0, &mut beta), Ok(4));
    assert_eq!(&beta, b"B\0\0\0");
    assert_eq!(fs.set_len(2, 9), Err(FsError::Io));

    let first = fs
        .read_dir(0, 0)
        .expect("first directory entry is readable")
        .expect("alpha is enumerated");
    let second = fs
        .read_dir(0, first.next_cursor)
        .expect("second directory entry is readable")
        .expect("beta is enumerated");
    assert_eq!((first.name, first.object_id), ("alpha", 1));
    assert_eq!((second.name, second.object_id), ("beta", 2));
    assert_eq!(fs.read_dir(0, second.next_cursor), Ok(None));
}

#[test]
fn ramfs_resize_accepts_exact_capacity_and_rejects_lengths_beyond_it() {
    let mut storage = [0xff; 4];
    let fs = RamFs::new(TranslatorId(6), "file", &mut storage, b"ab")
        .expect("valid writable filesystem");

    fs.set_len(1, 4)
        .expect("resize to exact capacity should succeed");
    assert_eq!(
        fs.set_len(1, 5),
        Err(FsError::Io),
        "resize one byte beyond capacity must fail"
    );
    assert_eq!(
        fs.set_len(1, u64::MAX),
        Err(FsError::Io),
        "resize to u64::MAX must fail"
    );
    let mut output = [0xff; 5];
    assert_eq!(
        fs.read(1, 0, &mut output),
        Ok(4),
        "failed resizes must leave the length at exact capacity"
    );
    assert_eq!(&output[..4], b"ab\0\0");
}

#[test]
fn ramfs_rejects_duplicate_names_without_changing_backing_storage() {
    let mut first_storage = [0xa5; 4];
    let mut second_storage = [0x5a; 4];
    let result = RamFs::from_files(
        TranslatorId(6),
        [
            RamFile::new("same", &mut first_storage, b"one")
                .expect("first file descriptor is valid"),
            RamFile::new("same", &mut second_storage, b"two")
                .expect("second file descriptor is valid"),
        ],
    );

    assert_eq!(result.err(), Some(FsError::Io));
    assert_eq!(first_storage, [0xa5; 4]);
    assert_eq!(second_storage, [0x5a; 4]);
}

#[test]
fn ramfs_validates_file_descriptors_and_supports_an_empty_root() {
    let mut storage = [0; 4];
    let valid_file =
        RamFile::new("file", &mut storage, b"ok").expect("valid file descriptor is constructed");
    assert_eq!(
        format!("{valid_file:?}"),
        "RamFile { name: \"file\", capacity: 4, initial_length: 2, mode: 0o644 }"
    );
    assert_eq!(
        RamFile::new("../bad", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new("bad/name", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new("bad\\\\name", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new("bad\0name", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new("", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new(".", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new("..", &mut storage, b"ok").err(),
        Some(FsError::Io)
    );
    assert_eq!(
        RamFile::new("valid", &mut storage, b"too long").err(),
        Some(FsError::Io)
    );

    let fs = RamFs::<0>::from_files(TranslatorId(7), [])
        .expect("empty file array creates an empty root");
    assert_eq!(
        fs.lookup("").expect("root lookup succeeds").kind,
        NodeKind::Directory
    );
    assert_eq!(fs.lookup("absent"), Err(FsError::NotFound));
    assert_eq!(fs.read(1, 0, &mut [0; 1]), Err(FsError::NotFound));
    assert_eq!(fs.write(1, 0, b"x"), Err(FsError::NotFound));
    assert_eq!(fs.set_len(1, 0), Err(FsError::NotFound));
    assert_eq!(fs.read_dir(0, 0), Ok(None));
    assert_eq!(fs.read_dir(0, 1), Err(FsError::Io));
}
