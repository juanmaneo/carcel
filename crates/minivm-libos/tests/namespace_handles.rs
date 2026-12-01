use core::cell::Cell;

use minivm_libos::{
    CreateKind, DirectoryEntry, FilesystemTranslator, FsError, MountTable, NamespaceError,
    NodeKind, TranslatorId, TranslatorNode, UnlinkKind,
};

struct TestTranslator {
    id: TranslatorId,
    contents: &'static [u8],
    read_calls: Cell<usize>,
    write_calls: Cell<usize>,
    read_dir_calls: Cell<usize>,
    lookup_at_calls: Cell<usize>,
    create_at_calls: Cell<usize>,
    unlink_at_calls: Cell<usize>,
    rename_at_calls: Cell<usize>,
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
    let first_translator = TestTranslator {
        id: TranslatorId(7),
        contents: b"first",
        read_calls: Cell::new(0),
        write_calls: Cell::new(0),
        read_dir_calls: Cell::new(0),
        lookup_at_calls: Cell::new(0),
        create_at_calls: Cell::new(0),
        unlink_at_calls: Cell::new(0),
        rename_at_calls: Cell::new(0),
    };
    let second_translator = TestTranslator {
        id: TranslatorId(7),
        contents: b"second",
        read_calls: Cell::new(0),
        write_calls: Cell::new(0),
        read_dir_calls: Cell::new(0),
        lookup_at_calls: Cell::new(0),
        create_at_calls: Cell::new(0),
        unlink_at_calls: Cell::new(0),
        rename_at_calls: Cell::new(0),
    };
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
