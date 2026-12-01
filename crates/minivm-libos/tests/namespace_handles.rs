use core::cell::Cell;

use minivm_libos::{
    CreateKind, DirectoryEntry, FilesystemTranslator, FsError, MountTable, NamespaceError,
    NamespaceId, NodeKind, TranslatorId, TranslatorNode, UnlinkKind,
};

struct TestTranslator {
    id: TranslatorId,
    contents: &'static [u8],
    read_calls: Cell<usize>,
    write_calls: Cell<usize>,
    read_dir_calls: Cell<usize>,
    lookup_at_calls: Cell<usize>,
    read_link_calls: Cell<usize>,
    create_at_calls: Cell<usize>,
    unlink_at_calls: Cell<usize>,
    link_at_calls: Cell<usize>,
    rename_at_calls: Cell<usize>,
}

impl TestTranslator {
    fn new(id: TranslatorId, contents: &'static [u8]) -> Self {
        Self {
            id,
            contents,
            read_calls: Cell::new(0),
            write_calls: Cell::new(0),
            read_dir_calls: Cell::new(0),
            lookup_at_calls: Cell::new(0),
            read_link_calls: Cell::new(0),
            create_at_calls: Cell::new(0),
            unlink_at_calls: Cell::new(0),
            link_at_calls: Cell::new(0),
            rename_at_calls: Cell::new(0),
        }
    }
}

impl FilesystemTranslator for TestTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" | "directory" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::File,
            }),
            "link" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::Symlink,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn lookup_at(&self, directory_id: u64, name: &str) -> Result<TranslatorNode, FsError> {
        self.lookup_at_calls.set(self.lookup_at_calls.get() + 1);
        if directory_id == 0 && name == "file" {
            return Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::File,
            });
        }
        Err(FsError::NotFound)
    }

    fn read_link(&self, _object_id: u64) -> Result<&str, FsError> {
        self.read_link_calls.set(self.read_link_calls.get() + 1);
        Ok("/file")
    }

    fn create_at(
        &self,
        _directory_id: u64,
        _name: &str,
        _kind: CreateKind,
    ) -> Result<TranslatorNode, FsError> {
        self.create_at_calls.set(self.create_at_calls.get() + 1);
        Err(FsError::Unsupported)
    }

    fn unlink_at(&self, _directory_id: u64, _name: &str, _kind: UnlinkKind) -> Result<(), FsError> {
        self.unlink_at_calls.set(self.unlink_at_calls.get() + 1);
        Err(FsError::Unsupported)
    }

    fn link_at(&self, _object_id: u64, _directory_id: u64, _name: &str) -> Result<(), FsError> {
        self.link_at_calls.set(self.link_at_calls.get() + 1);
        Err(FsError::Unsupported)
    }

    fn rename_at(
        &self,
        _old_directory_id: u64,
        _old_name: &str,
        _new_directory_id: u64,
        _new_name: &str,
    ) -> Result<(), FsError> {
        self.rename_at_calls.set(self.rename_at_calls.get() + 1);
        Err(FsError::Unsupported)
    }

    fn read(&self, object_id: u64, offset: u64, output: &mut [u8]) -> Result<usize, FsError> {
        self.read_calls.set(self.read_calls.get() + 1);
        if object_id != 1 {
            return Err(FsError::NotFound);
        }
        let offset = usize::try_from(offset).map_err(|_| FsError::Io)?;
        let Some(remaining) = self.contents.get(offset..) else {
            return Ok(0);
        };
        let count = core::cmp::min(remaining.len(), output.len());
        output[..count].copy_from_slice(&remaining[..count]);
        Ok(count)
    }

    fn write(&self, _object_id: u64, _offset: u64, input: &[u8]) -> Result<usize, FsError> {
        self.write_calls.set(self.write_calls.get() + 1);
        Ok(input.len())
    }

    fn read_dir(
        &self,
        _object_id: u64,
        _cursor: u64,
    ) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        self.read_dir_calls.set(self.read_dir_calls.get() + 1);
        Err(FsError::Io)
    }
}

#[test]
fn handle_cannot_be_replayed_through_another_table_with_same_translator_id() {
    let first_translator = TestTranslator::new(TranslatorId(7), b"first");
    let second_translator = TestTranslator::new(TranslatorId(7), b"second");
    let mut first_table = MountTable::<1>::new();
    first_table
        .mount("/", &first_translator)
        .expect("the first translator should mount");
    let mut second_table = MountTable::<1>::new();
    second_table
        .mount("/", &second_translator)
        .expect("the second translator should mount");

    let handle = first_table
        .lookup("/file")
        .expect("the first table should resolve its file");
    let mut output = [0; 6];

    assert_eq!(
        second_table.read(handle, 0, &mut output),
        Err(NamespaceError::InvalidHandle),
        "a handle from a different translator instance must be rejected"
    );
    assert_eq!(
        second_translator.read_calls.get(),
        0,
        "a foreign handle must be rejected before reaching the translator"
    );
    assert_eq!(
        second_table.write(handle, 0, b"blocked"),
        Err(NamespaceError::InvalidHandle),
        "a foreign handle must not be written through another translator instance"
    );
    assert_eq!(
        second_translator.write_calls.get(),
        0,
        "a foreign write must be rejected before reaching the translator"
    );

    let directory = first_table
        .lookup("/directory")
        .expect("the first table should resolve its directory");
    assert_eq!(
        second_table.read_dir(directory, 0),
        Err(NamespaceError::InvalidHandle),
        "a foreign directory handle must not be enumerated through another translator"
    );
    assert_eq!(
        second_translator.read_dir_calls.get(),
        0,
        "a foreign enumeration request must be rejected before reaching the translator"
    );
    assert_eq!(
        second_table.lookup_at(directory, "file"),
        Err(NamespaceError::InvalidHandle),
        "a foreign directory handle must not be used for child lookup"
    );
    assert_eq!(
        second_translator.lookup_at_calls.get(),
        0,
        "a foreign child lookup must be rejected before reaching the translator"
    );
    assert_eq!(
        second_table.create_at(directory, "new-file", CreateKind::File),
        Err(NamespaceError::InvalidHandle),
        "a foreign directory handle must not be used to create a child"
    );
    assert_eq!(
        second_translator.create_at_calls.get(),
        0,
        "a foreign child creation must be rejected before reaching the translator"
    );
    assert_eq!(
        second_table.unlink_at(directory, "file", UnlinkKind::File),
        Err(NamespaceError::InvalidHandle),
        "a foreign directory handle must not be used to remove a child"
    );
    assert_eq!(
        second_translator.unlink_at_calls.get(),
        0,
        "a foreign removal must be rejected before reaching the translator"
    );
    assert_eq!(
        second_table.rename_at(directory, "old", directory, "new"),
        Err(NamespaceError::InvalidHandle),
        "a foreign directory handle must not be used for a rename"
    );
    assert_eq!(
        second_translator.rename_at_calls.get(),
        0,
        "a foreign rename must be rejected before reaching the translator"
    );
}

#[test]
fn handle_cannot_be_replayed_between_tables_sharing_a_translator() {
    let translator = TestTranslator::new(TranslatorId(8), b"shared");
    let mut first_table = MountTable::<1>::with_id(NamespaceId(1));
    assert_eq!(
        first_table.id(),
        NamespaceId(1),
        "mount table should report its configured namespace id"
    );
    first_table
        .mount("/", &translator)
        .expect("the first table should mount the translator");
    let mut second_table = MountTable::<1>::with_id(NamespaceId(2));
    assert_eq!(
        second_table.id(),
        NamespaceId(2),
        "second mount table should report its configured namespace id"
    );
    second_table
        .mount("/", &translator)
        .expect("the second table should mount the same translator");

    let file = first_table
        .lookup("/file")
        .expect("the first table should resolve the file");
    let second_file = second_table
        .lookup("/file")
        .expect("the second table should resolve the file");
    assert_eq!(
        file.namespace_id(),
        NamespaceId(1),
        "handle should carry the issuing namespace id"
    );
    assert_ne!(
        file, second_file,
        "handles from different namespaces must not compare equal even for the same translator"
    );

    assert_eq!(
        second_table.read(file, 0, &mut [0; 6]),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on read"
    );
    assert_eq!(
        translator.read_calls.get(),
        0,
        "a foreign read must be rejected before reaching the shared translator"
    );
    assert_eq!(
        second_table.write(file, 0, b"blocked"),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on write"
    );
    assert_eq!(
        translator.write_calls.get(),
        0,
        "a foreign write must be rejected before reaching the shared translator"
    );

    let directory = first_table
        .lookup("/directory")
        .expect("the first table should resolve the directory");
    let second_directory = second_table
        .lookup("/directory")
        .expect("the second table should resolve the directory");
    assert_eq!(
        second_table.read_dir(directory, 0),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on read_dir"
    );
    assert_eq!(
        translator.read_dir_calls.get(),
        0,
        "a foreign read_dir must be rejected before reaching the shared translator"
    );
    assert_eq!(
        second_table.lookup_at(directory, "file"),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on lookup_at"
    );
    assert_eq!(
        translator.lookup_at_calls.get(),
        0,
        "a foreign lookup_at must be rejected before reaching the shared translator"
    );
    assert_eq!(
        second_table.create_at(directory, "new-file", CreateKind::File),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on create_at"
    );
    assert_eq!(
        translator.create_at_calls.get(),
        0,
        "a foreign create_at must be rejected before reaching the shared translator"
    );
    assert_eq!(
        second_table.unlink_at(directory, "file", UnlinkKind::File),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on unlink_at"
    );
    assert_eq!(
        translator.unlink_at_calls.get(),
        0,
        "a foreign unlink_at must be rejected before reaching the shared translator"
    );
    assert_eq!(
        second_table.link_at(file, second_directory, "alias"),
        Err(NamespaceError::InvalidHandle),
        "a foreign source handle must be rejected on link_at"
    );
    assert_eq!(
        second_table.link_at(second_file, directory, "alias"),
        Err(NamespaceError::InvalidHandle),
        "a foreign destination handle must be rejected on link_at"
    );
    assert_eq!(
        translator.link_at_calls.get(),
        0,
        "a foreign link_at must be rejected before reaching the shared translator"
    );
    assert_eq!(
        second_table.rename_at(directory, "old", second_directory, "new"),
        Err(NamespaceError::InvalidHandle),
        "a foreign source directory handle must be rejected on rename_at"
    );
    assert_eq!(
        second_table.rename_at(second_directory, "old", directory, "new"),
        Err(NamespaceError::InvalidHandle),
        "a foreign destination directory handle must be rejected on rename_at"
    );
    assert_eq!(
        translator.rename_at_calls.get(),
        0,
        "a foreign rename_at must be rejected before reaching the shared translator"
    );

    let symlink = first_table
        .lookup("/link")
        .expect("the first table should resolve the symlink");
    assert_eq!(
        second_table.read_link(symlink),
        Err(NamespaceError::InvalidHandle),
        "a handle issued by another mount table must be rejected on read_link"
    );
    assert_eq!(
        translator.read_link_calls.get(),
        0,
        "a foreign read_link must be rejected before reaching the shared translator"
    );
}
