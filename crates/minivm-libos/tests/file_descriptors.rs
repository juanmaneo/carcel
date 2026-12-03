use core::cell::Cell;

use minivm_libos::{
    DescriptorError, FileAccess, FileDescriptorTable, FilesystemTranslator, FsError, MemFs,
    MountTable, NamespaceError, NodeKind, SeekFrom, TranslatorId, TranslatorNode,
};

struct WritableTranslator {
    read_calls: Cell<usize>,
    write_calls: Cell<usize>,
}

impl FilesystemTranslator for WritableTranslator {
    fn id(&self) -> TranslatorId {
        TranslatorId(20)
    }

    fn lookup(&self, path: &str) -> Result<TranslatorNode, FsError> {
        match path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError> {
        self.read_calls.set(self.read_calls.get() + 1);
        if object_id != 1 {
            return Err(FsError::NotFound);
        }
        let contents = b"abcdef";
        let start = usize::try_from(offset).map_err(|_| FsError::Io)?;
        let Some(remaining_contents) = contents.get(start..) else {
            return Ok(0);
        };
        let count = core::cmp::min(remaining_contents.len(), output.len());
        output[..count].copy_from_slice(&remaining_contents[..count]);
        Ok(count)
    }

    fn write(&self, object_id: u64, _offset: u64, input: &[u8]) -> Result<usize, FsError> {
        self.write_calls.set(self.write_calls.get() + 1);
        if object_id != 1 {
            return Err(FsError::NotFound);
        }
        Ok(input.len())
    }
}

#[test]
fn descriptor_table_tracks_offsets_and_access_rights() {
    let fs = MemFs::new(TranslatorId(1), "data", b"abcdef").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs mounts");
    let mut descriptors = FileDescriptorTable::<2>::new();
    let fd = descriptors
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("file opens");
    let mut output = [0; 3];
    assert_eq!(descriptors.read(&mounts, fd, &mut output), Ok(3));
    assert_eq!(&output, b"abc");
    assert_eq!(descriptors.seek(fd, SeekFrom::Current(-1)), Ok(2));
    assert_eq!(descriptors.read(&mounts, fd, &mut output), Ok(3));
    assert_eq!(&output, b"cde");
    assert_eq!(
        descriptors.write(&mounts, fd, b"x"),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(descriptors.seek(fd, SeekFrom::Start(0)), Ok(0));
    assert_eq!(descriptors.seek(fd, SeekFrom::Current(2)), Ok(2));
}

#[test]
fn descriptor_table_rejects_invalid_handles_paths_kinds_and_capacity() {
    let fs = MemFs::new(TranslatorId(2), "data", b"bytes").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let fd = descriptors
        .open(&mounts, "/data", FileAccess::WriteOnly)
        .expect("file opens");
    assert_eq!(
        descriptors.open(&mounts, "/data", FileAccess::ReadOnly),
        Err(DescriptorError::CapacityExceeded)
    );
    assert_eq!(
        descriptors.read(&mounts, fd, &mut [0; 1]),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        descriptors.write(&mounts, fd, b"x"),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::Unsupported
        )))
    );
    assert_eq!(
        descriptors.open(&mounts, "/missing", FileAccess::ReadOnly),
        Err(DescriptorError::CapacityExceeded)
    );
    descriptors.close(fd).expect("descriptor closes");
    assert_eq!(
        descriptors.close(fd),
        Err(DescriptorError::InvalidDescriptor)
    );
    assert_eq!(
        descriptors.write(&mounts, fd, b"x"),
        Err(DescriptorError::InvalidDescriptor)
    );
    assert_eq!(
        descriptors.seek(fd, SeekFrom::Start(0)),
        Err(DescriptorError::InvalidDescriptor)
    );
    let replacement = descriptors
        .open(&mounts, "/data", FileAccess::ReadWrite)
        .expect("closed slot is reusable");
    assert_ne!(
        fd, replacement,
        "slot reuse must produce a fresh generation"
    );
    assert_eq!(
        descriptors.close(fd),
        Err(DescriptorError::InvalidDescriptor)
    );
    descriptors
        .close(replacement)
        .expect("replacement descriptor closes");
    assert_eq!(
        descriptors.open(&mounts, "/", FileAccess::ReadOnly),
        Err(DescriptorError::NotRegularFile)
    );
}

#[test]
fn descriptor_table_seeks_reject_underflow_and_overflow_without_mutating_position() {
    let fs = MemFs::new(TranslatorId(3), "data", b"abc").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let fd = descriptors
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("file opens");
    assert_eq!(
        descriptors.seek(fd, SeekFrom::Current(-1)),
        Err(DescriptorError::InvalidSeek)
    );
    assert_eq!(
        descriptors.seek(fd, SeekFrom::Start(u64::MAX)),
        Ok(u64::MAX)
    );
    assert_eq!(
        descriptors.seek(fd, SeekFrom::Current(1)),
        Err(DescriptorError::InvalidSeek)
    );
    assert_eq!(descriptors.seek(fd, SeekFrom::Start(0)), Ok(0));
}

#[test]
fn descriptor_access_denials_do_not_call_translator_io() {
    let translator = WritableTranslator {
        read_calls: Cell::new(0),
        write_calls: Cell::new(0),
    };
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &translator).expect("translator mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let fd = descriptors
        .open(&mounts, "/file", FileAccess::ReadOnly)
        .expect("file opens");
    let mut output = [0; 2];
    assert_eq!(descriptors.read(&mounts, fd, &mut []), Ok(0));
    assert_eq!(
        translator.read_calls.get(),
        0,
        "empty reads should not reach the translator"
    );
    assert_eq!(
        descriptors.write(&mounts, fd, b"no"),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(
        translator.write_calls.get(),
        0,
        "write denial must precede translator call"
    );
    assert_eq!(descriptors.read(&mounts, fd, &mut output), Ok(2));
    assert_eq!(translator.read_calls.get(), 1);
    assert_eq!(
        descriptors.seek(fd, SeekFrom::Start(u64::MAX)),
        Ok(u64::MAX)
    );
    assert_eq!(
        descriptors.read(&mounts, fd, &mut output),
        Err(DescriptorError::InvalidSeek)
    );
    assert_eq!(
        translator.read_calls.get(),
        1,
        "offset overflow must be rejected before translator call"
    );
}

#[test]
fn descriptor_table_tracks_successful_write_offsets_and_empty_writes() {
    let translator = WritableTranslator {
        read_calls: Cell::new(0),
        write_calls: Cell::new(0),
    };
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &translator).expect("translator mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let fd = descriptors
        .open(&mounts, "/file", FileAccess::WriteOnly)
        .expect("file opens");
    assert_eq!(descriptors.write(&mounts, fd, b""), Ok(0));
    assert_eq!(translator.write_calls.get(), 0);
    assert_eq!(descriptors.write(&mounts, fd, b"data"), Ok(4));
    assert_eq!(translator.write_calls.get(), 1);
    assert_eq!(descriptors.seek(fd, SeekFrom::Current(0)), Ok(4));
    assert_eq!(
        descriptors.seek(fd, SeekFrom::Start(u64::MAX)),
        Ok(u64::MAX)
    );
    assert_eq!(
        descriptors.write(&mounts, fd, b"x"),
        Err(DescriptorError::InvalidSeek)
    );
    assert_eq!(
        translator.write_calls.get(),
        1,
        "write offset overflow must be rejected before translator call"
    );
    assert_eq!(
        descriptors.read(&mounts, fd, &mut [0; 1]),
        Err(DescriptorError::PermissionDenied)
    );
    assert_eq!(translator.read_calls.get(), 0);
}

#[test]
fn descriptor_rejects_foreign_mount_table_handles_before_io() {
    let translator = WritableTranslator {
        read_calls: Cell::new(0),
        write_calls: Cell::new(0),
    };
    let mut first = MountTable::<1>::with_id(minivm_libos::NamespaceId(10));
    first.mount("/", &translator).expect("first mounts");
    let mut second = MountTable::<1>::with_id(minivm_libos::NamespaceId(11));
    second.mount("/", &translator).expect("second mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    let fd = descriptors
        .open(&first, "/file", FileAccess::ReadWrite)
        .expect("file opens");
    assert_eq!(
        descriptors.read(&second, fd, &mut [0; 1]),
        Err(DescriptorError::Namespace(NamespaceError::InvalidHandle))
    );
    assert_eq!(
        descriptors.write(&second, fd, b"x"),
        Err(DescriptorError::Namespace(NamespaceError::InvalidHandle))
    );
    assert_eq!(translator.read_calls.get(), 0);
    assert_eq!(translator.write_calls.get(), 0);
}

#[test]
fn descriptor_table_propagates_lookup_and_write_errors() {
    let fs = MemFs::new(TranslatorId(30), "data", b"content").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs mounts");
    let mut descriptors = FileDescriptorTable::<1>::new();
    assert_eq!(
        descriptors.open(&mounts, "/missing", FileAccess::ReadOnly),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::NotFound
        )))
    );
    let fd = descriptors
        .open(&mounts, "/data", FileAccess::WriteOnly)
        .expect("file opens after a failed lookup");
    assert_eq!(
        descriptors.write(&mounts, fd, b"x"),
        Err(DescriptorError::Namespace(NamespaceError::Translator(
            FsError::Unsupported
        )))
    );
}

#[test]
fn descriptor_table_handles_zero_capacity_and_out_of_range_descriptors() {
    let fs = MemFs::new(TranslatorId(31), "data", b"content").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs mounts");
    let mut full_table = FileDescriptorTable::<2>::new();
    full_table
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("first file opens");
    let second = full_table
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("second file opens");
    let mut short_table = FileDescriptorTable::<1>::default();
    assert_eq!(
        short_table.read(&mounts, second, &mut [0; 1]),
        Err(DescriptorError::InvalidDescriptor)
    );
    let mut empty_table = FileDescriptorTable::<0>::default();
    assert_eq!(
        empty_table.open(&mounts, "/data", FileAccess::ReadOnly),
        Err(DescriptorError::CapacityExceeded)
    );
}

#[test]
fn descriptor_error_display_keeps_typed_failure_context() {
    let errors = [
        DescriptorError::CapacityExceeded,
        DescriptorError::InvalidDescriptor,
        DescriptorError::NotRegularFile,
        DescriptorError::PermissionDenied,
        DescriptorError::InvalidSeek,
        DescriptorError::GenerationExhausted,
        DescriptorError::Namespace(NamespaceError::InvalidHandle),
    ];
    for error in errors {
        assert!(
            !error.to_string().is_empty(),
            "every descriptor failure should have a diagnostic"
        );
    }
}
