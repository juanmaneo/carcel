use minivm_libos::{
    DescriptorError, FileAccess, FileDescriptorTable, FilesystemTranslator, FsError, MemFs,
    MountTable, NamespaceError, NamespaceId, NodeKind, ObjectMetadata, RamFile, RamFs,
    TranslatorId, TranslatorNode,
};

/// A translator whose metadata is unsupported for object 1 and fails for object 2.
struct Opaque;

impl FilesystemTranslator for Opaque {
    fn id(&self) -> TranslatorId {
        TranslatorId(40)
    }

    fn lookup(&self, path: &str) -> Result<TranslatorNode, FsError> {
        match path {
            "file" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::File,
            }),
            "broken" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn metadata(&self, object_id: u64) -> Result<ObjectMetadata, FsError> {
        match object_id {
            2 => Err(FsError::Io),
            _ => Err(FsError::Unsupported),
        }
    }

    fn read(&self, _object_id: u64, _offset: u64, _output: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }
}

fn ramfs_with_mode<'a>(storage: &'a mut [u8; 8], mode: u16) -> RamFs<'a, 1> {
    let file = RamFile::new("file", storage, b"abc")
        .expect("valid file")
        .with_mode(mode)
        .expect("valid mode");
    RamFs::from_files(TranslatorId(41), [file]).expect("valid filesystem")
}

#[test]
fn ramfs_files_start_at_tick_zero_and_clock_is_caller_controlled() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(1), "file", &mut storage, b"abc").expect("valid filesystem");
    assert_eq!(fs.clock(), 0, "a new filesystem starts at tick zero");
    assert_eq!(fs.metadata(1).expect("file metadata").modified, 0);
    assert_eq!(fs.metadata(0).expect("root metadata").modified, 0);
    fs.set_clock(9);
    assert_eq!(fs.clock(), 9, "set_clock should replace the clock");
    fs.set_clock(3);
    assert_eq!(fs.clock(), 3, "the clock may move backwards");
    assert_eq!(
        fs.metadata(1).expect("file metadata").modified,
        0,
        "moving the clock alone must not touch files"
    );
}

#[test]
fn ramfs_write_stamps_the_current_tick_only_when_bytes_change() {
    let mut storage = [0; 4];
    let fs = RamFs::new(TranslatorId(2), "file", &mut storage, b"").expect("valid filesystem");
    fs.set_clock(5);
    assert_eq!(fs.write(1, 0, b""), Ok(0));
    assert_eq!(
        fs.metadata(1).expect("metadata").modified,
        0,
        "an empty write changes nothing"
    );
    assert_eq!(fs.write(1, 4, b"x"), Ok(0));
    assert_eq!(
        fs.metadata(1).expect("metadata").modified,
        0,
        "a write beyond the storage is dropped and changes nothing"
    );
    assert_eq!(fs.write(1, 0, b"ab"), Ok(2));
    assert_eq!(fs.metadata(1).expect("metadata").modified, 5);
    fs.set_clock(8);
    assert_eq!(fs.write(1, 2, b"cd"), Ok(2));
    assert_eq!(
        fs.metadata(1).expect("metadata").modified,
        8,
        "a later write records the later tick"
    );
}

#[test]
fn ramfs_set_len_stamps_only_on_success() {
    let mut storage = [0; 4];
    let fs = RamFs::new(TranslatorId(3), "file", &mut storage, b"ab").expect("valid filesystem");
    fs.set_clock(7);
    assert_eq!(fs.set_len(1, 5), Err(FsError::Io));
    assert_eq!(
        fs.metadata(1).expect("metadata").modified,
        0,
        "a rejected resize must not stamp the file"
    );
    assert_eq!(fs.set_len(1, 1), Ok(()));
    assert_eq!(fs.metadata(1).expect("metadata").modified, 7);
}

#[test]
fn ramfs_set_mode_and_set_modified_update_files_and_validate_inputs() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(4), "file", &mut storage, b"abc").expect("valid filesystem");
    assert_eq!(fs.set_mode(1, 0o600), Ok(()));
    assert_eq!(fs.metadata(1).expect("metadata").mode, 0o600);
    assert_eq!(
        fs.set_mode(1, 0o1000),
        Err(FsError::Io),
        "bits outside the permission mask are rejected"
    );
    assert_eq!(
        fs.metadata(1).expect("metadata").mode,
        0o600,
        "a rejected mode leaves the old mode"
    );
    assert_eq!(fs.set_mode(2, 0o600), Err(FsError::NotFound));
    assert_eq!(
        fs.set_mode(0, 0o600),
        Err(FsError::PermissionDenied),
        "the root directory mode is immutable"
    );
    assert_eq!(fs.set_modified(1, 42), Ok(()));
    assert_eq!(fs.metadata(1).expect("metadata").modified, 42);
    assert_eq!(
        fs.metadata(1).expect("metadata").size,
        3,
        "set_modified must not change the content"
    );
    assert_eq!(fs.set_modified(2, 1), Err(FsError::NotFound));
    assert_eq!(fs.set_modified(0, 1), Err(FsError::PermissionDenied));
}

#[test]
fn translators_without_mutable_metadata_reject_mode_and_time_updates() {
    let fs = MemFs::new(TranslatorId(5), "file", b"abc").expect("valid filesystem");
    assert_eq!(fs.set_mode(1, 0o644), Err(FsError::Unsupported));
    assert_eq!(fs.set_modified(1, 1), Err(FsError::Unsupported));
}

#[test]
fn mount_table_routes_mode_and_time_updates_and_rejects_foreign_handles() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(6), "file", &mut storage, b"abc").expect("valid filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let file = mounts.lookup("/file").expect("file resolves");
    assert_eq!(mounts.set_mode(file, 0o400), Ok(()));
    assert_eq!(mounts.set_modified(file, 11), Ok(()));
    let metadata = mounts.metadata(file).expect("metadata");
    assert_eq!((metadata.mode, metadata.modified), (0o400, 11));
    assert_eq!(
        mounts.set_mode(file, 0o1000),
        Err(NamespaceError::Translator(FsError::Io))
    );
    let other = MountTable::<1>::with_id(NamespaceId(9));
    assert_eq!(
        other.set_mode(file, 0o400),
        Err(NamespaceError::InvalidHandle),
        "a handle from another namespace must be rejected"
    );
    assert_eq!(
        other.set_modified(file, 1),
        Err(NamespaceError::InvalidHandle)
    );
}

#[test]
fn open_enforces_owner_read_and_write_bits_for_each_access() {
    let cases = [
        (0o000, [false, false, false]),
        (0o400, [true, false, false]),
        (0o200, [false, true, false]),
        (0o600, [true, true, true]),
        (0o044, [false, false, false]),
        (0o755, [true, true, true]),
    ];
    for (mode, [read_only, write_only, read_write]) in cases {
        let mut storage = [0; 8];
        let fs = ramfs_with_mode(&mut storage, mode);
        let mut mounts = MountTable::<1>::new();
        mounts.mount("/", &fs).expect("ramfs mounts");
        for (access, allowed) in [
            (FileAccess::ReadOnly, read_only),
            (FileAccess::WriteOnly, write_only),
            (FileAccess::ReadWrite, read_write),
        ] {
            let mut descriptors = FileDescriptorTable::<1>::new();
            let result = descriptors.open(&mounts, "/file", access);
            if allowed {
                assert!(
                    result.is_ok(),
                    "mode {mode:#o} should permit {access:?} opens"
                );
            } else {
                assert_eq!(
                    result,
                    Err(DescriptorError::PermissionDenied),
                    "mode {mode:#o} should refuse {access:?} opens"
                );
            }
        }
    }
}

#[test]
fn refused_open_consumes_no_descriptor_slot() {
    let mut storage = [0; 8];
    let fs = ramfs_with_mode(&mut storage, 0o444);
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    assert_eq!(
        descriptors.open(&mounts, "/file", FileAccess::WriteOnly),
        Err(DescriptorError::PermissionDenied)
    );
    descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("the only slot is still free after a refused open");
}

#[test]
fn directories_are_mode_checked_like_files() {
    let mut storage = [0; 8];
    let fs = ramfs_with_mode(&mut storage, 0o644);
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<2>::new();
    descriptors
        .open(&mounts, "/", FileAccess::ReadWrite)
        .expect("the 0o755 root permits every access");
    let memfs = MemFs::new(TranslatorId(42), "file", b"abc").expect("valid filesystem");
    let mut memfs_mounts = MountTable::<1>::new();
    memfs_mounts.mount("/", &memfs).expect("memfs mounts");
    assert_eq!(
        descriptors.open(&memfs_mounts, "/", FileAccess::WriteOnly),
        Err(DescriptorError::PermissionDenied),
        "the read-only 0o555 root refuses write access"
    );
}

#[test]
fn open_skips_mode_checks_when_the_translator_reports_no_metadata() {
    let fs = Opaque;
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("translator mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    descriptors
        .open(&mounts, "/file", FileAccess::ReadWrite)
        .expect("translators without metadata keep their previous behaviour");
}

#[test]
fn open_propagates_metadata_failures_without_consuming_a_slot() {
    let fs = Opaque;
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("translator mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    assert_eq!(
        descriptors.open(&mounts, "/broken", FileAccess::ReadOnly),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::Io
        )))
    );
    descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("the failed open did not consume the slot");
}

#[test]
fn stat_reflects_live_size_mode_and_time_with_read_access() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(7), "file", &mut storage, b"abc").expect("valid filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<2>::new();
    let reader = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("file opens");
    let writer = descriptors
        .open(&mounts, "/file", FileAccess::ReadWrite)
        .expect("file opens for writing");
    assert_eq!(
        descriptors.stat(&mounts, reader),
        Ok(ObjectMetadata {
            size: 3,
            mode: 0o644,
            modified: 0
        })
    );
    fs.set_clock(12);
    descriptors
        .write(&mounts, writer, b"defgh")
        .expect("write succeeds");
    assert_eq!(
        descriptors.stat(&mounts, reader),
        Ok(ObjectMetadata {
            size: 5,
            mode: 0o644,
            modified: 12
        }),
        "a read-only descriptor should observe another descriptor's write"
    );
}

#[test]
fn stat_of_a_directory_descriptor_reports_the_root_mode() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(8), "file", &mut storage, b"abc").expect("valid filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let directory = descriptors
        .open(&mounts, "/", FileAccess::ReadOnly)
        .expect("root opens");
    assert_eq!(
        descriptors.stat(&mounts, directory),
        Ok(ObjectMetadata {
            size: 0,
            mode: 0o755,
            modified: 0
        })
    );
}

#[test]
fn stat_set_mode_and_set_modified_reject_invalid_descriptors() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(9), "file", &mut storage, b"abc").expect("valid filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let descriptor = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("file opens");
    descriptors.close(descriptor).expect("descriptor closes");
    assert_eq!(
        descriptors.stat(&mounts, descriptor),
        Err(DescriptorError::InvalidDescriptor)
    );
    assert_eq!(
        descriptors.set_mode(&mounts, descriptor, 0o600),
        Err(DescriptorError::InvalidDescriptor)
    );
    assert_eq!(
        descriptors.set_modified(&mounts, descriptor, 1),
        Err(DescriptorError::InvalidDescriptor)
    );
    let reopened = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("slot reopens");
    assert_eq!(
        descriptors.stat(&mounts, descriptor),
        Err(DescriptorError::InvalidDescriptor),
        "a stale descriptor stays invalid after its slot is reused"
    );
    assert!(descriptors.stat(&mounts, reopened).is_ok());
    let empty = FileDescriptorTable::<0>::new();
    assert_eq!(
        empty.stat(&mounts, descriptor),
        Err(DescriptorError::InvalidDescriptor),
        "a descriptor outside the table is invalid"
    );
}

#[test]
fn set_mode_governs_later_opens_but_not_open_descriptors() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(10), "file", &mut storage, b"abc").expect("valid filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<3>::new();
    let writer = descriptors
        .open(&mounts, "/file", FileAccess::ReadWrite)
        .expect("file opens while writable");
    assert_eq!(descriptors.set_mode(&mounts, writer, 0o444), Ok(()));
    assert_eq!(descriptors.stat(&mounts, writer).expect("stat").mode, 0o444);
    assert_eq!(
        descriptors.write(&mounts, writer, b"z"),
        Ok(1),
        "an already open descriptor keeps its access"
    );
    assert_eq!(
        descriptors.open(&mounts, "/file", FileAccess::WriteOnly),
        Err(DescriptorError::PermissionDenied),
        "a later open observes the new mode"
    );
    assert_eq!(descriptors.set_mode(&mounts, writer, 0o666), Ok(()));
    descriptors
        .open(&mounts, "/file", FileAccess::WriteOnly)
        .expect("restoring the mode permits writes again");
}

#[test]
fn set_mode_and_set_modified_propagate_translator_errors() {
    let mut storage = [0; 8];
    let fs = RamFs::new(TranslatorId(11), "file", &mut storage, b"abc").expect("valid filesystem");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("ramfs mounts");
    let mut descriptors = FileDescriptorTable::<2>::new();
    let file = descriptors
        .open(&mounts, "/file", FileAccess::ReadWrite)
        .expect("file opens");
    assert_eq!(
        descriptors.set_mode(&mounts, file, 0o1000),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::Io
        )))
    );
    assert_eq!(descriptors.set_modified(&mounts, file, 99), Ok(()));
    assert_eq!(descriptors.stat(&mounts, file).expect("stat").modified, 99);
    let directory = descriptors
        .open(&mounts, "/", FileAccess::ReadWrite)
        .expect("root opens");
    assert_eq!(
        descriptors.set_modified(&mounts, directory, 1),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::PermissionDenied
        ))),
        "the root directory's metadata is immutable"
    );
}

#[test]
fn stat_reports_unsupported_metadata_as_a_namespace_error() {
    let fs = Opaque;
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("translator mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let descriptor = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("file opens");
    assert_eq!(
        descriptors.stat(&mounts, descriptor),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::Unsupported
        )))
    );
}

#[test]
fn local_modes_validate_every_bit_and_have_typed_errors() {
    use minivm_libos::{FileMode, FileModeError};
    assert_eq!(FileMode::DEFAULT.bits(), 0o644);
    for bits in 0..=0o777 {
        assert_eq!(
            FileMode::new(bits)
                .expect("permission bits are valid")
                .bits(),
            bits
        );
    }
    for bits in [0o1000, 0o4000, 0x8000, u16::MAX] {
        assert_eq!(
            FileMode::new(bits),
            Err(FileModeError),
            "unsupported bits must not be truncated"
        );
    }
    let error: &dyn std::error::Error = &FileModeError;
    assert_eq!(error.to_string(), "file mode contains bits outside 0o777");
    assert!(
        error.source().is_none(),
        "a validation error has no underlying cause"
    );
}

#[test]
fn metadata_operations_enforce_descriptor_rights_before_routing() {
    let mut storage = [0; 8];
    let fs = ramfs_with_mode(&mut storage, 0o600);
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("mount filesystem");
    let foreign = MountTable::<0>::with_id(NamespaceId(99));
    let mut descriptors = FileDescriptorTable::<3>::new();
    let reader = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("open reader");
    let writer = descriptors
        .open(&mounts, "/file", FileAccess::WriteOnly)
        .expect("open writer");
    let both = descriptors
        .open(&mounts, "/file", FileAccess::ReadWrite)
        .expect("open read/write");
    assert_eq!(
        descriptors.set_mode(&foreign, reader, 0),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors.set_modified(&foreign, reader, 9),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors.stat(&foreign, writer),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors.stat(&mounts, writer),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors.set_mode(&mounts, reader, 0),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors.set_modified(&mounts, reader, 9),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors
            .stat(&mounts, both)
            .expect("unchanged metadata")
            .mode,
        0o600
    );
    assert_eq!(descriptors.set_mode(&mounts, writer, 0o400), Ok(()));
    assert_eq!(descriptors.set_modified(&mounts, writer, u64::MAX), Ok(()));
    assert_eq!(
        descriptors
            .stat(&mounts, reader)
            .expect("read metadata")
            .modified,
        u64::MAX
    );
    assert_eq!(
        descriptors.stat(&foreign, reader),
        Err(DescriptorError::Namespace(NamespaceError::InvalidHandle))
    );
    assert_eq!(
        descriptors.set_mode(&foreign, writer, 0),
        Err(DescriptorError::Namespace(NamespaceError::InvalidHandle))
    );
    assert_eq!(
        descriptors.set_modified(&foreign, writer, 0),
        Err(DescriptorError::Namespace(NamespaceError::InvalidHandle))
    );
    let unmounted = MountTable::<0>::new();
    assert_eq!(
        descriptors.stat(&unmounted, both),
        Err(DescriptorError::Namespace(NamespaceError::InvalidHandle))
    );
}

#[test]
fn immutable_memfs_can_report_a_caller_supplied_timestamp() {
    let fs = MemFs::new(TranslatorId(81), "file", b"abc")
        .expect("valid filesystem")
        .with_modified(u64::MAX);
    assert_eq!(fs.metadata(1).expect("file metadata").modified, u64::MAX);
    assert_eq!(fs.metadata(0).expect("root metadata").modified, 0);
    assert_eq!(fs.set_modified(1, 0), Err(FsError::Unsupported));
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("mount filesystem");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let file = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("open reader");
    assert_eq!(
        descriptors
            .stat(&mounts, file)
            .expect("stat through namespace")
            .modified,
        u64::MAX
    );
    assert_eq!(
        descriptors.set_modified(&mounts, file, 0),
        Err(DescriptorError::PermissionDenied)
    );
}

#[test]
fn metadata_is_per_file_and_content_changes_use_explicit_ticks_without_overflow() {
    let mut first_storage = [0; 3];
    let mut second_storage = [0; 3];
    let fs = RamFs::from_files(
        TranslatorId(82),
        [
            RamFile::new("first", &mut first_storage, b"a").expect("first file"),
            RamFile::new("second", &mut second_storage, b"b").expect("second file"),
        ],
    )
    .expect("distinct files");
    let original = fs.metadata(2).expect("second metadata");
    fs.set_clock(u64::MAX);
    assert_eq!(
        fs.write(1, 2, b"long"),
        Ok(1),
        "a partial write stamps accepted bytes"
    );
    fs.set_mode(1, 0o777).expect("set first mode");
    assert_eq!(
        fs.metadata(1),
        Ok(ObjectMetadata {
            size: 3,
            mode: 0o777,
            modified: u64::MAX
        })
    );
    assert_eq!(fs.set_len(1, u64::MAX), Err(FsError::Io));
    assert_eq!(fs.write(1, u64::MAX, b"x"), Ok(0));
    assert_eq!(
        fs.metadata(1).expect("no mutation on failure").modified,
        u64::MAX
    );
    assert_eq!(
        fs.metadata(2),
        Ok(original),
        "one file's metadata changes must not affect another"
    );
    fs.set_clock(0);
    fs.set_len(1, 0).expect("truncate to zero");
    assert_eq!(
        fs.metadata(1),
        Ok(ObjectMetadata {
            size: 0,
            mode: 0o777,
            modified: 0
        })
    );
}
