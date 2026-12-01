use minivm_libos::{
    FilesystemTranslator, FsError, FsHandle, MountTable, NamespaceError, NodeKind, TranslatorId,
    TranslatorNode,
};

struct TestTranslator {
    id: TranslatorId,
    read_error: Option<FsError>,
}

impl FilesystemTranslator for TestTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        let node = match relative_path {
            "file" | "directory" => TranslatorNode {
                object_id: 1,
                kind: if relative_path == "file" {
                    NodeKind::File
                } else {
                    NodeKind::Directory
                },
            },
            "other-file" => TranslatorNode {
                object_id: 2,
                kind: NodeKind::File,
            },
            _ => return Err(FsError::NotFound),
        };
        Ok(node)
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        if let Some(error) = self.read_error {
            return Err(error);
        }
        Ok(0)
    }
}

#[test]
fn mount_table_exposes_state_and_rejects_conflicting_mounts() {
    let first = TestTranslator {
        id: TranslatorId(1),
        read_error: None,
    };
    let second = TestTranslator {
        id: TranslatorId(2),
        read_error: None,
    };
    let mut table = MountTable::<1>::default();

    assert!(table.is_empty(), "a new mount table should start empty");
    assert_eq!(table.len(), 0, "a new mount table should have no entries");
    table
        .mount("/", &first)
        .expect("the first mount should fit in the table");
    assert!(
        !table.is_empty(),
        "a mounted translator makes the table non-empty"
    );
    assert_eq!(table.len(), 1, "the table should report its mounted entry");
    assert_eq!(
        table.mount("/", &first),
        Err(NamespaceError::AlreadyMounted),
        "mounting the same virtual path twice should fail"
    );
    assert_eq!(
        table.mount("/other", &second),
        Err(NamespaceError::MountTableFull),
        "mounting beyond the fixed table capacity should fail"
    );
}

#[test]
fn lookup_rejects_relative_paths_and_translates_server_errors() {
    let translator = TestTranslator {
        id: TranslatorId(3),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/data", &translator)
        .expect("the data translator should mount");

    assert_eq!(
        table.lookup("data/file"),
        Err(NamespaceError::InvalidPath),
        "filesystem lookup should reject relative paths"
    );
    assert_eq!(
        table.lookup("/data/missing"),
        Err(NamespaceError::Translator(FsError::NotFound)),
        "translator lookup failures should reach the caller"
    );
    assert_eq!(
        table.lookup("/database/file"),
        Err(NamespaceError::NoTranslator),
        "a mount should not claim a longer path sharing only its prefix"
    );
}

#[test]
fn read_rejects_directories_and_propagates_translator_errors() {
    let translator = TestTranslator {
        id: TranslatorId(4),
        read_error: Some(FsError::Io),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/directory")
        .expect("the translator should resolve the directory");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");
    let mut output = [0; 1];

    assert_eq!(
        table.read(directory, 0, &mut output),
        Err(NamespaceError::Translator(FsError::IsDirectory)),
        "directories should not be read as file handles"
    );
    assert_eq!(
        table.read(file, 0, &mut output),
        Err(NamespaceError::Translator(FsError::Io)),
        "translator read failures should reach the caller"
    );
}

#[test]
fn filesystem_handles_expose_stable_object_metadata_and_instance_equality() {
    let first = TestTranslator {
        id: TranslatorId(5),
        read_error: None,
    };
    let second = TestTranslator {
        id: TranslatorId(5),
        read_error: None,
    };
    let mut first_table = MountTable::<1>::new();
    first_table
        .mount("/", &first)
        .expect("the first translator should mount");
    let mut second_table = MountTable::<1>::new();
    second_table
        .mount("/", &second)
        .expect("the second translator should mount");
    let file = first_table
        .lookup("/file")
        .expect("the first translator should resolve the file");
    let same_file = first_table
        .lookup("/file")
        .expect("the first translator should resolve the same file again");
    let other_file = first_table
        .lookup("/other-file")
        .expect("the first translator should resolve another file");
    let directory = first_table
        .lookup("/directory")
        .expect("the first translator should resolve the directory");
    let foreign_file = second_table
        .lookup("/file")
        .expect("the second translator should resolve its file");

    assert_eq!(
        file.kind(),
        NodeKind::File,
        "the handle should retain node kind"
    );
    assert_eq!(
        file.object_id(),
        1,
        "the handle should retain object identity"
    );
    assert_eq!(
        file.translator_id(),
        TranslatorId(5),
        "the handle should retain the translator's public ID"
    );
    assert_eq!(
        file, same_file,
        "repeated lookup should produce an equal handle"
    );
    assert_ne!(
        file, other_file,
        "distinct object IDs should produce unequal handles"
    );
    assert_ne!(
        file, directory,
        "distinct node kinds should produce unequal handles"
    );
    assert_ne!(
        file, foreign_file,
        "different translator instances should produce unequal handles"
    );
    assert!(
        format!("{file:?}").contains("translator_id"),
        "debug output should identify the handle's translator"
    );
}

#[test]
fn mount_table_rejects_noncanonical_component_paths() {
    let translator = TestTranslator {
        id: TranslatorId(6),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/data", &translator)
        .expect("the data translator should mount");

    for path in ["/data/./file", "/data//file", "/data/../secret"] {
        assert_eq!(
            table.lookup(path),
            Err(NamespaceError::InvalidPath),
            "noncanonical components should be rejected before translator lookup"
        );
    }
}

#[test]
fn handles_are_the_public_identity_type() {
    fn assert_handle_type(_: FsHandle<'_>) {}

    let translator = TestTranslator {
        id: TranslatorId(7),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    assert_handle_type(
        table
            .lookup("/file")
            .expect("the translator should resolve its file"),
    );
}
