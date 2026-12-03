use minivm_libos::{
    FilesystemTranslator, FsError, MemFs, MountTable, NamespaceError, NodeKind, TranslatorId,
};

#[test]
fn mounted_memfs_resolves_reads_and_enumerates_its_root_file() {
    let fs = MemFs::new(TranslatorId(1), "message", b"hello").expect("valid read-only filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs should mount at root");

    let root = mounts.lookup("/").expect("root should resolve");
    let file = mounts.lookup("/message").expect("file should resolve");
    assert_eq!(file.kind(), NodeKind::File);
    let mut output = [0; 8];
    assert_eq!(mounts.read(file, 0, &mut output), Ok(5));
    assert_eq!(&output[..5], b"hello");
    assert_eq!(mounts.read(file, 5, &mut output), Ok(0));
    assert_eq!(
        mounts.write(file, 0, b"blocked"),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );

    let entry = mounts
        .read_dir(root, 0)
        .expect("root should enumerate")
        .expect("file should appear");
    assert_eq!(entry.name, "message");
    assert_eq!(entry.object_id, file.object_id());
    assert_eq!(mounts.read_dir(root, entry.next_cursor), Ok(None));
    assert_eq!(
        mounts.lookup("/missing"),
        Err(NamespaceError::Translator(FsError::NotFound))
    );
}

#[test]
fn memfs_rejects_invalid_names_and_non_root_directory_operations() {
    assert_eq!(
        MemFs::new(TranslatorId(2), "../escape", b"x").err(),
        Some(FsError::Io)
    );
    let fs = MemFs::new(TranslatorId(3), "f", b"data").expect("valid filesystem");
    assert_eq!(fs.lookup("f").expect("file lookup").kind, NodeKind::File);
    assert_eq!(fs.lookup("missing"), Err(FsError::NotFound));
    assert_eq!(
        fs.lookup_at(0, "f").expect("child lookup").kind,
        NodeKind::File
    );
    assert_eq!(fs.lookup_at(0, "missing"), Err(FsError::NotFound));
    assert_eq!(fs.lookup_at(1, "f"), Err(FsError::NotDirectory));
    assert_eq!(fs.read_dir(1, 0), Err(FsError::NotDirectory));
    assert_eq!(fs.read_dir(0, 2), Err(FsError::Io));
    assert_eq!(fs.read(2, 0, &mut []), Err(FsError::NotFound));
    assert_eq!(fs.read(1, u64::MAX, &mut []), Ok(0));
    assert_eq!(fs.read(1, u64::MAX, &mut [0; 1]), Ok(0));
    assert_eq!(fs.read(0, 0, &mut []), Err(FsError::IsDirectory));
}
