use core::cell::Cell;

use minivm_libos::{
    CreateKind, DirectoryEntry, FilesystemTranslator, FsError, FsHandle, MountTable,
    NamespaceError, NodeKind, TranslatorId, TranslatorNode, UnlinkKind,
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
            "" => TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            },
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
            "symlink" => TranslatorNode {
                object_id: 3,
                kind: NodeKind::Symlink,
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

struct CreateTranslator {
    id: TranslatorId,
    create_at_calls: Cell<usize>,
}

impl FilesystemTranslator for CreateTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" | "parent" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 99,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn create_at(
        &self,
        directory_id: u64,
        name: &str,
        kind: CreateKind,
    ) -> Result<TranslatorNode, FsError> {
        self.create_at_calls.set(self.create_at_calls.get() + 1);
        if directory_id != 0 {
            return Err(FsError::NotDirectory);
        }
        if name == "error" {
            return Err(FsError::Io);
        }
        if name == "wrong-kind" {
            return Ok(TranslatorNode {
                object_id: 9,
                kind: NodeKind::Directory,
            });
        }
        let node = match kind {
            CreateKind::File => TranslatorNode {
                object_id: 7,
                kind: NodeKind::File,
            },
            CreateKind::Directory => TranslatorNode {
                object_id: 8,
                kind: NodeKind::Directory,
            },
        };
        Ok(node)
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }
}

struct UnlinkTranslator {
    id: TranslatorId,
    unlink_at_calls: Cell<(usize, usize)>,
}

impl FilesystemTranslator for UnlinkTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" | "parent" => Ok(TranslatorNode {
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

    fn unlink_at(&self, directory_id: u64, name: &str, kind: UnlinkKind) -> Result<(), FsError> {
        if directory_id != 0 {
            return Err(FsError::NotDirectory);
        }
        if name == "error" {
            return Err(FsError::Io);
        }
        let (file_calls, directory_calls) = self.unlink_at_calls.get();
        let calls = match kind {
            UnlinkKind::File => (file_calls + 1, directory_calls),
            UnlinkKind::Directory => (file_calls, directory_calls + 1),
        };
        self.unlink_at_calls.set(calls);
        Ok(())
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }
}

struct RenameTranslator {
    id: TranslatorId,
    rename_at_calls: Cell<usize>,
    directory_ids: Cell<(u64, u64)>,
}

impl FilesystemTranslator for RenameTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "other-parent" => Ok(TranslatorNode {
                object_id: 42,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 99,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn rename_at(
        &self,
        old_directory_id: u64,
        old_name: &str,
        new_directory_id: u64,
        new_name: &str,
    ) -> Result<(), FsError> {
        self.rename_at_calls.set(self.rename_at_calls.get() + 1);
        self.directory_ids.set((old_directory_id, new_directory_id));
        if old_name == "error" || new_name == "error" {
            return Err(FsError::Io);
        }
        if old_name != "source" || new_name != "destination" {
            return Err(FsError::NotFound);
        }
        Ok(())
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }
}

struct LinkTranslator {
    id: TranslatorId,
    link_at_calls: Cell<usize>,
    linked_objects: Cell<(u64, u64)>,
}

impl FilesystemTranslator for LinkTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" | "other-parent" => Ok(TranslatorNode {
                object_id: if relative_path.is_empty() { 0 } else { 42 },
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 99,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn link_at(&self, object_id: u64, directory_id: u64, name: &str) -> Result<(), FsError> {
        self.link_at_calls.set(self.link_at_calls.get() + 1);
        self.linked_objects.set((object_id, directory_id));
        if name == "error" {
            return Err(FsError::Io);
        }
        if name != "alias" {
            return Err(FsError::NotFound);
        }
        Ok(())
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }
}

struct ChildLookupTranslator {
    id: TranslatorId,
    lookup_at_calls: Cell<usize>,
}

impl FilesystemTranslator for ChildLookupTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "parent" => Ok(TranslatorNode {
                object_id: 42,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 99,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn lookup_at(&self, directory_id: u64, name: &str) -> Result<TranslatorNode, FsError> {
        self.lookup_at_calls.set(self.lookup_at_calls.get() + 1);
        if directory_id != 42 {
            return Err(FsError::NotDirectory);
        }
        if name == "child" {
            return Ok(TranslatorNode {
                object_id: 7,
                kind: NodeKind::File,
            });
        }
        Err(FsError::NotFound)
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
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
fn handle_relative_lookup_returns_an_identity_bound_child_handle() {
    let translator = ChildLookupTranslator {
        id: TranslatorId(21),
        lookup_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/parent")
        .expect("the translator should resolve the parent directory");

    let child = table
        .lookup_at(directory, "child")
        .expect("the translator should resolve a child relative to its directory");
    assert_eq!(
        child.object_id(),
        7,
        "the child handle should retain the translator's object identity"
    );
    assert_eq!(
        child.kind(),
        NodeKind::File,
        "the child handle should retain the translator's node kind"
    );
    let mut output = [0; 1];
    assert_eq!(
        table.read(child, 0, &mut output),
        Ok(0),
        "the returned child handle should remain usable for object I/O"
    );
    assert_eq!(
        translator.lookup_at_calls.get(),
        1,
        "a valid child lookup should reach the owning translator once"
    );
}

#[test]
fn handle_relative_lookup_rejects_invalid_names_before_the_translator() {
    let translator = ChildLookupTranslator {
        id: TranslatorId(22),
        lookup_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/parent")
        .expect("the translator should resolve the parent directory");

    for name in [
        "",
        ".",
        "..",
        "child/grandchild",
        "child\\grandchild",
        "/child",
        "nul\0child",
    ] {
        assert_eq!(
            table.lookup_at(directory, name),
            Err(NamespaceError::InvalidPath),
            "child lookup should reject invalid path components"
        );
    }
    assert_eq!(
        translator.lookup_at_calls.get(),
        0,
        "invalid child names must be rejected before reaching the translator"
    );
}

#[test]
fn handle_relative_lookup_rejects_files_before_the_translator() {
    let translator = ChildLookupTranslator {
        id: TranslatorId(23),
        lookup_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.lookup_at(file, "child"),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "child lookup should reject file handles as parents"
    );
    assert_eq!(
        translator.lookup_at_calls.get(),
        0,
        "a non-directory handle must be rejected before reaching the translator"
    );
}

#[test]
fn handle_relative_lookup_propagates_translator_errors() {
    let translator = ChildLookupTranslator {
        id: TranslatorId(24),
        lookup_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/parent")
        .expect("the translator should resolve the parent directory");

    assert_eq!(
        table.lookup_at(directory, "missing"),
        Err(NamespaceError::Translator(FsError::NotFound)),
        "child lookup should preserve translator failures"
    );
    assert_eq!(
        translator.lookup_at_calls.get(),
        1,
        "a valid child lookup should reach the translator before propagating its error"
    );
}

#[test]
fn translators_without_handle_relative_lookup_reject_it_as_unsupported() {
    let translator = TestTranslator {
        id: TranslatorId(25),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/directory")
        .expect("the translator should resolve its directory");

    assert_eq!(
        table.lookup_at(directory, "file"),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without handle-relative lookup should fail closed"
    );
}

#[test]
fn create_at_returns_handles_for_requested_file_and_directory_kinds() {
    let translator = CreateTranslator {
        id: TranslatorId(26),
        create_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    let created_file = table
        .create_at(directory, "new-file", CreateKind::File)
        .expect("the translator should create a file");
    let created_directory = table
        .create_at(directory, "new-directory", CreateKind::Directory)
        .expect("the translator should create a directory");
    assert_eq!(
        created_file.object_id(),
        7,
        "the created file handle should retain the translator object identity"
    );
    assert_eq!(
        created_file.kind(),
        NodeKind::File,
        "the created file handle should retain its node kind"
    );
    assert_eq!(
        created_directory.object_id(),
        8,
        "the created directory handle should retain the translator object identity"
    );
    assert_eq!(
        created_directory.kind(),
        NodeKind::Directory,
        "the created directory handle should retain its node kind"
    );
    assert_eq!(
        translator.create_at_calls.get(),
        2,
        "each valid create request should reach the translator once"
    );
}

#[test]
fn create_at_rejects_invalid_names_before_the_translator() {
    let translator = CreateTranslator {
        id: TranslatorId(27),
        create_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    for name in ["", ".", "..", "child/grandchild", "/child", "nul\0child"] {
        assert_eq!(
            table.create_at(directory, name, CreateKind::File),
            Err(NamespaceError::InvalidPath),
            "child creation should reject invalid path components"
        );
    }
    assert_eq!(
        translator.create_at_calls.get(),
        0,
        "invalid child names must be rejected before reaching the translator"
    );
}

#[test]
fn create_at_rejects_file_parents_before_the_translator() {
    let translator = CreateTranslator {
        id: TranslatorId(28),
        create_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.create_at(file, "child", CreateKind::File),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "file handles must not be used as creation parents"
    );
    assert_eq!(
        translator.create_at_calls.get(),
        0,
        "a file parent must be rejected before reaching the translator"
    );
}

#[test]
fn create_at_propagates_translator_errors() {
    let translator = CreateTranslator {
        id: TranslatorId(29),
        create_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.create_at(directory, "error", CreateKind::File),
        Err(NamespaceError::Translator(FsError::Io)),
        "the translator's create failure should reach the caller"
    );
    assert_eq!(
        translator.create_at_calls.get(),
        1,
        "a valid create request should reach the translator before propagating its error"
    );
}

#[test]
fn create_at_rejects_a_translator_returning_the_wrong_node_kind() {
    let translator = CreateTranslator {
        id: TranslatorId(31),
        create_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.create_at(directory, "wrong-kind", CreateKind::File),
        Err(NamespaceError::UnexpectedNodeKind),
        "creation should reject metadata inconsistent with the requested object kind"
    );
    assert_eq!(
        translator.create_at_calls.get(),
        1,
        "the malformed translator response should only follow one creation request"
    );
}

#[test]
fn translators_without_creation_support_reject_create_requests() {
    let translator = TestTranslator {
        id: TranslatorId(30),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/directory")
        .expect("the translator should resolve its directory");

    assert_eq!(
        table.create_at(directory, "new-file", CreateKind::File),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without creation support should fail closed"
    );
}

#[test]
fn unlink_at_forwards_file_and_directory_removals() {
    let translator = UnlinkTranslator {
        id: TranslatorId(32),
        unlink_at_calls: Cell::new((0, 0)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.unlink_at(directory, "file", UnlinkKind::File),
        Ok(()),
        "the namespace should forward non-directory entry removal"
    );
    assert_eq!(
        table.unlink_at(directory, "child-directory", UnlinkKind::Directory),
        Ok(()),
        "the namespace should forward directory removal"
    );
    assert_eq!(
        translator.unlink_at_calls.get(),
        (1, 1),
        "each removal kind should reach the translator once"
    );
}

#[test]
fn unlink_at_rejects_invalid_names_before_the_translator() {
    let translator = UnlinkTranslator {
        id: TranslatorId(33),
        unlink_at_calls: Cell::new((0, 0)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    for name in ["", ".", "..", "child/grandchild", "/child", "nul\0child"] {
        assert_eq!(
            table.unlink_at(directory, name, UnlinkKind::File),
            Err(NamespaceError::InvalidPath),
            "removal should reject invalid path components"
        );
    }
    assert_eq!(
        translator.unlink_at_calls.get(),
        (0, 0),
        "invalid child names must be rejected before reaching the translator"
    );
}

#[test]
fn unlink_at_rejects_file_parents_before_the_translator() {
    let translator = UnlinkTranslator {
        id: TranslatorId(34),
        unlink_at_calls: Cell::new((0, 0)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve its file");

    assert_eq!(
        table.unlink_at(file, "child", UnlinkKind::File),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "file handles must not be used as removal parents"
    );
    assert_eq!(
        translator.unlink_at_calls.get(),
        (0, 0),
        "a file parent must be rejected before reaching the translator"
    );
}

#[test]
fn unlink_at_propagates_translator_errors() {
    let translator = UnlinkTranslator {
        id: TranslatorId(35),
        unlink_at_calls: Cell::new((0, 0)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.unlink_at(directory, "error", UnlinkKind::File),
        Err(NamespaceError::Translator(FsError::Io)),
        "the translator's removal error should reach the caller"
    );
}

#[test]
fn translators_without_removal_support_reject_unlink_requests() {
    let translator = TestTranslator {
        id: TranslatorId(36),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/directory")
        .expect("the translator should resolve its directory");

    assert_eq!(
        table.unlink_at(directory, "child", UnlinkKind::File),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without removal support should fail closed"
    );
}

#[test]
fn link_at_forwards_object_and_parent_identity_to_the_translator() {
    let translator = LinkTranslator {
        id: TranslatorId(46),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let source = table
        .lookup("/file")
        .expect("the translator should resolve the source file");
    let directory = table
        .lookup("/other-parent")
        .expect("the translator should resolve the destination directory");

    assert_eq!(
        table.link_at(source, directory, "alias"),
        Ok(()),
        "the namespace should forward a same-translator hard link"
    );
    assert_eq!(
        translator.link_at_calls.get(),
        1,
        "a valid hard link should reach the translator once"
    );
    assert_eq!(
        translator.linked_objects.get(),
        (99, 42),
        "the translator should receive the source object and destination directory IDs"
    );
}

#[test]
fn link_at_rejects_invalid_names_before_the_translator() {
    let translator = LinkTranslator {
        id: TranslatorId(47),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let source = table
        .lookup("/file")
        .expect("the translator should resolve the source file");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    for name in ["..", "nested/alias", ""] {
        assert_eq!(
            table.link_at(source, directory, name),
            Err(NamespaceError::InvalidPath),
            "hard links must reject names that are not canonical components"
        );
    }
    assert_eq!(
        translator.link_at_calls.get(),
        0,
        "invalid hard-link names must be rejected before reaching the translator"
    );
}

#[test]
fn link_at_rejects_non_directory_destinations_before_the_translator() {
    let translator = LinkTranslator {
        id: TranslatorId(48),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let source = table
        .lookup("/file")
        .expect("the translator should resolve the source file");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve its file");

    assert_eq!(
        table.link_at(source, file, "alias"),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "a file handle must not be used as a hard-link destination directory"
    );
    assert_eq!(
        translator.link_at_calls.get(),
        0,
        "a non-directory destination must be rejected before reaching the translator"
    );
}

#[test]
fn link_at_rejects_foreign_source_and_destination_handles() {
    let translator = LinkTranslator {
        id: TranslatorId(49),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let foreign_translator = LinkTranslator {
        id: TranslatorId(49),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let mut foreign_table = MountTable::<1>::new();
    foreign_table
        .mount("/", &foreign_translator)
        .expect("the foreign root translator should mount");
    let source = table
        .lookup("/file")
        .expect("the translator should resolve the source file");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");
    let foreign_source = foreign_table
        .lookup("/file")
        .expect("the foreign translator should resolve its source file");
    let foreign_directory = foreign_table
        .lookup("/")
        .expect("the foreign translator should resolve its root directory");

    assert_eq!(
        table.link_at(foreign_source, directory, "alias"),
        Err(NamespaceError::InvalidHandle),
        "a source handle from another mount table must be rejected"
    );
    assert_eq!(
        table.link_at(source, foreign_directory, "alias"),
        Err(NamespaceError::InvalidHandle),
        "a destination handle from another mount table must be rejected"
    );
    assert_eq!(
        translator.link_at_calls.get(),
        0,
        "foreign handles must be rejected before reaching the translator"
    );
    assert_eq!(
        foreign_translator.link_at_calls.get(),
        0,
        "foreign handles must not reach their owning translator"
    );
}

#[test]
fn link_at_rejects_cross_translator_operations() {
    let source_translator = LinkTranslator {
        id: TranslatorId(50),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let destination_translator = LinkTranslator {
        id: TranslatorId(51),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/source", &source_translator)
        .expect("the source translator should mount");
    table
        .mount("/destination", &destination_translator)
        .expect("the destination translator should mount");
    let source = table
        .lookup("/source/file")
        .expect("the source translator should resolve its file");
    let directory = table
        .lookup("/destination")
        .expect("the destination translator should resolve its mount root");

    assert_eq!(
        table.link_at(source, directory, "alias"),
        Err(NamespaceError::CrossTranslator),
        "hard links must not cross translator boundaries"
    );
    assert_eq!(
        source_translator.link_at_calls.get(),
        0,
        "cross-translator hard links must not reach the source translator"
    );
    assert_eq!(
        destination_translator.link_at_calls.get(),
        0,
        "cross-translator hard links must not reach the destination translator"
    );
}

#[test]
fn link_at_propagates_translator_errors() {
    let translator = LinkTranslator {
        id: TranslatorId(52),
        link_at_calls: Cell::new(0),
        linked_objects: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let source = table
        .lookup("/file")
        .expect("the translator should resolve the source file");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.link_at(source, directory, "error"),
        Err(NamespaceError::Translator(FsError::Io)),
        "the translator's hard-link error should reach the caller"
    );
}

#[test]
fn translators_without_hard_link_support_reject_link_requests() {
    let translator = TestTranslator {
        id: TranslatorId(53),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let source = table
        .lookup("/file")
        .expect("the translator should resolve the source file");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.link_at(source, directory, "alias"),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without hard-link support should fail closed"
    );
}

#[test]
fn rename_at_forwards_same_translator_directory_handles() {
    let translator = RenameTranslator {
        id: TranslatorId(37),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let root = table
        .lookup("/")
        .expect("the translator should resolve its root directory");
    let destination = table
        .lookup("/other-parent")
        .expect("the translator should resolve the destination directory");

    assert_eq!(
        table.rename_at(root, "source", destination, "destination"),
        Ok(()),
        "the namespace should forward a rename between directories in one translator"
    );
    assert_eq!(
        translator.rename_at_calls.get(),
        1,
        "a valid rename should reach the translator once"
    );
    assert_eq!(
        translator.directory_ids.get(),
        (0, 42),
        "the translator should receive the object IDs from both directory handles"
    );
}

#[test]
fn rename_at_rejects_invalid_names_before_the_translator() {
    let translator = RenameTranslator {
        id: TranslatorId(38),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    for (old_name, new_name) in [("..", "new"), ("old", "nested/child"), ("", "new")] {
        assert_eq!(
            table.rename_at(directory, old_name, directory, new_name),
            Err(NamespaceError::InvalidPath),
            "rename should reject non-canonical source and destination names"
        );
    }
    assert_eq!(
        translator.rename_at_calls.get(),
        0,
        "invalid rename names must be rejected before reaching the translator"
    );
}

#[test]
fn rename_at_rejects_non_directory_parents_before_the_translator() {
    let translator = RenameTranslator {
        id: TranslatorId(39),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve its file");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.rename_at(file, "source", directory, "destination"),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "a file handle must not be used as a rename parent"
    );
    assert_eq!(
        translator.rename_at_calls.get(),
        0,
        "a non-directory parent must be rejected before reaching the translator"
    );
}

#[test]
fn rename_at_rejects_a_non_directory_destination_parent_before_the_translator() {
    let translator = RenameTranslator {
        id: TranslatorId(44),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve its file");

    assert_eq!(
        table.rename_at(directory, "source", file, "destination"),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "a file handle must not be used as the destination rename parent"
    );
    assert_eq!(
        translator.rename_at_calls.get(),
        0,
        "a non-directory destination parent must be rejected before reaching the translator"
    );
}

#[test]
fn rename_at_rejects_a_foreign_destination_handle_before_the_translator() {
    let translator = RenameTranslator {
        id: TranslatorId(45),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let foreign_translator = RenameTranslator {
        id: TranslatorId(45),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let mut foreign_table = MountTable::<1>::new();
    foreign_table
        .mount("/", &foreign_translator)
        .expect("the foreign root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");
    let foreign_directory = foreign_table
        .lookup("/")
        .expect("the foreign translator should resolve its root directory");

    assert_eq!(
        table.rename_at(directory, "source", foreign_directory, "destination"),
        Err(NamespaceError::InvalidHandle),
        "a destination handle from another table must be rejected"
    );
    assert_eq!(
        translator.rename_at_calls.get(),
        0,
        "an unowned destination handle must be rejected before reaching the translator"
    );
    assert_eq!(
        foreign_translator.rename_at_calls.get(),
        0,
        "an unowned destination handle must not reach its foreign translator"
    );
}

#[test]
fn rename_at_rejects_cross_translator_operations() {
    let left_translator = RenameTranslator {
        id: TranslatorId(40),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let right_translator = RenameTranslator {
        id: TranslatorId(41),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/left", &left_translator)
        .expect("the left translator should mount");
    table
        .mount("/right", &right_translator)
        .expect("the right translator should mount");
    let left = table
        .lookup("/left")
        .expect("the left translator should resolve its mount root");
    let right = table
        .lookup("/right")
        .expect("the right translator should resolve its mount root");

    assert_eq!(
        table.rename_at(left, "source", right, "destination"),
        Err(NamespaceError::CrossTranslator),
        "cross-translator rename must fail rather than attempt a non-atomic move"
    );
    assert_eq!(
        left_translator.rename_at_calls.get(),
        0,
        "cross-translator rename must not reach the source translator"
    );
    assert_eq!(
        right_translator.rename_at_calls.get(),
        0,
        "cross-translator rename must not reach the destination translator"
    );
}

#[test]
fn rename_at_propagates_translator_errors() {
    let translator = RenameTranslator {
        id: TranslatorId(42),
        rename_at_calls: Cell::new(0),
        directory_ids: Cell::new((u64::MAX, u64::MAX)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.rename_at(directory, "error", directory, "destination"),
        Err(NamespaceError::Translator(FsError::Io)),
        "the translator's rename error should reach the caller"
    );
}

#[test]
fn translators_without_rename_support_reject_rename_requests() {
    let translator = TestTranslator {
        id: TranslatorId(43),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.rename_at(directory, "old", directory, "new"),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without rename support should fail closed"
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

    assert_eq!(
        table.mount("/invalid/", &translator),
        Err(NamespaceError::InvalidPath),
        "mount paths with trailing separators should be rejected"
    );
    assert_eq!(
        table.mount("/invalid\\path", &translator),
        Err(NamespaceError::InvalidPath),
        "mount paths must reject host-specific backslash separators"
    );

    for path in [
        "/data/./file",
        "/data//file",
        "/data/../secret",
        "/data\\..\\secret",
        "/data/bad\0name",
    ] {
        assert_eq!(
            table.lookup(path),
            Err(NamespaceError::InvalidPath),
            "noncanonical components should be rejected before translator lookup"
        );
    }
}

#[test]
fn longest_mount_wins_and_handles_read_from_the_selected_translator() {
    let root_translator = TestTranslator {
        id: TranslatorId(8),
        read_error: None,
    };
    let data_translator = TestTranslator {
        id: TranslatorId(9),
        read_error: None,
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/", &root_translator)
        .expect("the root translator should mount");
    table
        .mount("/data", &data_translator)
        .expect("the data translator should mount below the root");

    let data_root = table
        .lookup("/data")
        .expect("the nested mount should resolve its root directory");
    assert_eq!(
        data_root.translator_id(),
        TranslatorId(9),
        "an exact mount-point path should be owned by the nested translator"
    );
    assert_eq!(
        data_root.kind(),
        NodeKind::Directory,
        "an exact mount-point lookup should resolve the translator root directory"
    );

    let data_file = table
        .lookup("/data/file")
        .expect("the longest matching mount should resolve the data file");
    assert_eq!(
        data_file.translator_id(),
        TranslatorId(9),
        "the nested mount should own paths below its mount point"
    );
    let mut output = [0; 1];
    assert_eq!(
        table.read(data_file, 0, &mut output),
        Ok(0),
        "a successful translator read should return its byte count"
    );

    let root_file = table
        .lookup("/file")
        .expect("paths outside the nested mount should use the root translator");
    assert_eq!(
        root_file.translator_id(),
        TranslatorId(8),
        "the root mount should handle paths outside nested mounts"
    );
}

#[test]
fn reads_reject_handles_not_owned_by_the_mount_table() {
    let translator = TestTranslator {
        id: TranslatorId(10),
        read_error: None,
    };
    let mut owner_table = MountTable::<1>::new();
    owner_table
        .mount("/", &translator)
        .expect("the owner table should mount its translator");
    let file = owner_table
        .lookup("/file")
        .expect("the owner table should resolve its file");
    let other_table = MountTable::<1>::new();
    let mut output = [0; 1];

    assert_eq!(
        other_table.read(file, 0, &mut output),
        Err(NamespaceError::InvalidHandle),
        "a table must not read a handle from a translator it does not own"
    );
}

#[test]
fn foreign_handle_operations_never_reach_an_unmounted_translator() {
    let translator = HandleOperationTranslator {
        id: TranslatorId(62),
        operation_calls: Cell::new((0, 0, 0)),
    };
    let mut owner_table = MountTable::<1>::new();
    owner_table
        .mount("/", &translator)
        .expect("the owner table should mount its translator");
    let file = owner_table
        .lookup("/file")
        .expect("the owner table should resolve its file");
    let directory = owner_table
        .lookup("/")
        .expect("the owner table should resolve its directory");
    let other_table = MountTable::<1>::new();
    let mut output = [0; 1];

    assert_eq!(
        other_table.read(file, 0, &mut output),
        Err(NamespaceError::InvalidHandle),
        "a foreign file handle must not be read through another table"
    );
    assert_eq!(
        other_table.write(file, 0, b"x"),
        Err(NamespaceError::InvalidHandle),
        "a foreign file handle must not be written through another table"
    );
    assert_eq!(
        other_table.read_dir(directory, 0),
        Err(NamespaceError::InvalidHandle),
        "a foreign directory handle must not be enumerated through another table"
    );
    assert_eq!(
        translator.operation_calls.get(),
        (0, 0, 0),
        "unowned operations must be rejected before invoking the translator"
    );
}

#[test]
fn mount_table_rejects_distinct_translators_with_duplicate_ids() {
    let first_translator = TestTranslator {
        id: TranslatorId(11),
        read_error: None,
    };
    let second_translator = TestTranslator {
        id: TranslatorId(11),
        read_error: None,
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/first", &first_translator)
        .expect("the first translator should mount");

    assert_eq!(
        table.mount("/second", &second_translator),
        Err(NamespaceError::DuplicateTranslatorId),
        "distinct translator instances must not reuse an identity"
    );
}

#[test]
fn mounts_one_translator_at_multiple_paths_for_bind_like_aliases() {
    let translator = TestTranslator {
        id: TranslatorId(12),
        read_error: None,
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    table
        .mount("/data", &translator)
        .expect("the same translator should support a bind-like alias");

    let root = table
        .lookup("/")
        .expect("the root alias should resolve the translator root");
    let alias = table
        .lookup("/data")
        .expect("the bind-like alias should resolve the same translator root");
    assert_eq!(
        root, alias,
        "aliases to one translator root should preserve object identity"
    );

    let file = table
        .lookup("/data/file")
        .expect("paths below the alias should resolve through the shared translator");
    let mut output = [0; 1];
    assert_eq!(
        table.read(file, 0, &mut output),
        Ok(0),
        "the alias should return handles that the mount table can read"
    );
}

struct NonFileIoTranslator {
    id: TranslatorId,
    read_write_calls: Cell<(usize, usize)>,
}

impl FilesystemTranslator for NonFileIoTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "symlink" => Ok(TranslatorNode {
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

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        let (reads, writes) = self.read_write_calls.get();
        self.read_write_calls.set((reads + 1, writes));
        Ok(0)
    }

    fn write(&self, _: u64, _: u64, input: &[u8]) -> Result<usize, FsError> {
        let (reads, writes) = self.read_write_calls.get();
        self.read_write_calls.set((reads, writes + 1));
        Ok(input.len())
    }
}

struct SymlinkTranslator {
    id: TranslatorId,
    target: &'static str,
    read_link_error: Option<FsError>,
    read_link_calls: Cell<usize>,
}

impl FilesystemTranslator for SymlinkTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 0,
                kind: NodeKind::Directory,
            }),
            "link" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::Symlink,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }

    fn read_link(&self, _: u64) -> Result<&str, FsError> {
        self.read_link_calls.set(self.read_link_calls.get() + 1);
        if let Some(error) = self.read_link_error {
            return Err(error);
        }
        Ok(self.target)
    }
}

struct DirectoryEntryTranslator {
    id: TranslatorId,
    entry_name: &'static str,
    read_dir_calls: Cell<usize>,
}

impl FilesystemTranslator for DirectoryEntryTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        if relative_path.is_empty() {
            Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::Directory,
            })
        } else {
            Err(FsError::NotFound)
        }
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }

    fn read_dir(&self, _: u64, _: u64) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        self.read_dir_calls.set(self.read_dir_calls.get() + 1);
        Ok(Some(DirectoryEntry {
            name: self.entry_name,
            object_id: 2,
            kind: NodeKind::File,
            next_cursor: 1,
        }))
    }
}

struct WriteTranslator {
    id: TranslatorId,
    write_error: Option<FsError>,
    write_calls: Cell<usize>,
    read_dir_error: Option<FsError>,
    read_dir_calls: Cell<usize>,
}

struct InvalidIoCountTranslator {
    id: TranslatorId,
}

struct HandleOperationTranslator {
    id: TranslatorId,
    operation_calls: Cell<(usize, usize, usize)>,
}

impl FilesystemTranslator for HandleOperationTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        let (reads, writes, enumerations) = self.operation_calls.get();
        self.operation_calls.set((reads + 1, writes, enumerations));
        Ok(0)
    }

    fn write(&self, _: u64, _: u64, input: &[u8]) -> Result<usize, FsError> {
        let (reads, writes, enumerations) = self.operation_calls.get();
        self.operation_calls.set((reads, writes + 1, enumerations));
        Ok(input.len())
    }

    fn read_dir(&self, _: u64, _: u64) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        let (reads, writes, enumerations) = self.operation_calls.get();
        self.operation_calls.set((reads, writes, enumerations + 1));
        Ok(None)
    }
}

impl FilesystemTranslator for InvalidIoCountTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(2)
    }

    fn write(&self, _: u64, _: u64, _: &[u8]) -> Result<usize, FsError> {
        Ok(2)
    }
}

impl FilesystemTranslator for WriteTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
            "" | "directory" => Ok(TranslatorNode {
                object_id: 1,
                kind: NodeKind::Directory,
            }),
            "file" => Ok(TranslatorNode {
                object_id: 2,
                kind: NodeKind::File,
            }),
            _ => Err(FsError::NotFound),
        }
    }

    fn read(&self, _object_id: u64, _offset: u64, _output: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }

    fn write(&self, _object_id: u64, _offset: u64, input: &[u8]) -> Result<usize, FsError> {
        self.write_calls.set(self.write_calls.get() + 1);
        if let Some(error) = self.write_error {
            return Err(error);
        }
        Ok(input.len())
    }

    fn read_dir(
        &self,
        _object_id: u64,
        cursor: u64,
    ) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        self.read_dir_calls.set(self.read_dir_calls.get() + 1);
        if let Some(error) = self.read_dir_error {
            return Err(error);
        }
        if cursor == 0 {
            return Ok(Some(DirectoryEntry {
                name: "alpha",
                object_id: 2,
                kind: NodeKind::File,
                next_cursor: 1,
            }));
        }
        Ok(None)
    }
}

#[test]
fn writes_forward_to_the_translator() {
    let translator = WriteTranslator {
        id: TranslatorId(13),
        write_error: None,
        write_calls: Cell::new(0),
        read_dir_error: None,
        read_dir_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.write(file, 0, b"data"),
        Ok(4),
        "a writable translator should report its written byte count"
    );
    assert_eq!(
        translator.write_calls.get(),
        1,
        "a valid file write should reach the translator once"
    );
}

#[test]
fn namespace_rejects_translator_io_counts_larger_than_buffers() {
    let translator = InvalidIoCountTranslator {
        id: TranslatorId(61),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");
    let mut output = [0; 1];

    assert_eq!(
        table.read(file, 0, &mut output),
        Err(NamespaceError::InvalidIoCount),
        "a read count larger than the output buffer must be rejected"
    );
    assert_eq!(
        table.write(file, 0, b"x"),
        Err(NamespaceError::InvalidIoCount),
        "a write count larger than the input buffer must be rejected"
    );
}

#[test]
fn writes_reject_directories_before_the_translator() {
    let translator = WriteTranslator {
        id: TranslatorId(14),
        write_error: None,
        write_calls: Cell::new(0),
        read_dir_error: None,
        read_dir_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/directory")
        .expect("the translator should resolve the directory");

    assert_eq!(
        table.write(directory, 0, b"data"),
        Err(NamespaceError::Translator(FsError::IsDirectory)),
        "directory handles must not be passed to the translator's file writer"
    );
    assert_eq!(
        translator.write_calls.get(),
        0,
        "directory writes must be rejected before reaching the translator"
    );
}

#[test]
fn writes_propagate_translator_errors() {
    let translator = WriteTranslator {
        id: TranslatorId(15),
        write_error: Some(FsError::PermissionDenied),
        write_calls: Cell::new(0),
        read_dir_error: None,
        read_dir_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.write(file, 0, b"data"),
        Err(NamespaceError::Translator(FsError::PermissionDenied)),
        "the caller should receive the translator's write error"
    );
    assert_eq!(
        translator.write_calls.get(),
        1,
        "a valid write request should reach the translator before its error is returned"
    );
}

#[test]
fn translators_without_write_support_reject_writes_as_unsupported() {
    let translator = TestTranslator {
        id: TranslatorId(16),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.write(file, 0, b"data"),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without write support should fail closed"
    );
}

#[test]
fn directory_enumeration_returns_entries_and_end_of_directory() {
    let translator = WriteTranslator {
        id: TranslatorId(17),
        write_error: None,
        write_calls: Cell::new(0),
        read_dir_error: None,
        read_dir_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    let entry = table
        .read_dir(directory, 0)
        .expect("the translator should enumerate the first entry")
        .expect("the first directory entry should exist");
    assert_eq!(
        entry,
        DirectoryEntry {
            name: "alpha",
            object_id: 2,
            kind: NodeKind::File,
            next_cursor: 1,
        },
        "enumeration should preserve translator-owned entry metadata"
    );
    assert_ne!(
        entry,
        DirectoryEntry {
            name: "beta",
            ..entry
        },
        "directory entries with different names should not compare equal"
    );
    assert_ne!(
        entry,
        DirectoryEntry {
            object_id: 3,
            ..entry
        },
        "directory entries with different object IDs should not compare equal"
    );
    assert_ne!(
        entry,
        DirectoryEntry {
            kind: NodeKind::Directory,
            ..entry
        },
        "directory entries with different node kinds should not compare equal"
    );
    assert_ne!(
        entry,
        DirectoryEntry {
            next_cursor: 2,
            ..entry
        },
        "directory entries with different cursors should not compare equal"
    );
    assert!(
        format!("{entry:?}").contains("next_cursor"),
        "directory entry debug output should include its continuation cursor"
    );
    assert_eq!(
        table.read_dir(directory, entry.next_cursor),
        Ok(None),
        "a completed directory should report end-of-directory"
    );
    assert_eq!(
        translator.read_dir_calls.get(),
        2,
        "each directory cursor request should reach the translator"
    );
}

#[test]
fn generic_read_and_write_reject_symlink_and_device_handles() {
    let translator = NonFileIoTranslator {
        id: TranslatorId(60),
        read_write_calls: Cell::new((0, 0)),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let mut output = [0; 1];

    for path in ["/symlink", "/device"] {
        let handle = table
            .lookup(path)
            .expect("the translator should resolve the non-file object");
        assert_eq!(
            table.read(handle, 0, &mut output),
            Err(NamespaceError::Translator(FsError::Unsupported)),
            "generic reads must reject non-file object handles"
        );
        assert_eq!(
            table.write(handle, 0, b"data"),
            Err(NamespaceError::Translator(FsError::Unsupported)),
            "generic writes must reject non-file object handles"
        );
    }
    assert_eq!(
        translator.read_write_calls.get(),
        (0, 0),
        "non-file data operations must be denied before reaching the translator"
    );
}

#[test]
fn read_link_returns_target_text_without_following_the_symlink() {
    let translator = SymlinkTranslator {
        id: TranslatorId(54),
        target: "../../secret",
        read_link_error: None,
        read_link_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let link = table
        .lookup("/link")
        .expect("the translator should resolve the symlink");

    assert_eq!(
        table.read_link(link),
        Ok("../../secret"),
        "the namespace should return symlink text without resolving traversal"
    );
    assert_eq!(
        translator.read_link_calls.get(),
        1,
        "a valid symlink read should reach the translator once"
    );
}

#[test]
fn read_link_rejects_non_symlinks_before_the_translator() {
    let translator = SymlinkTranslator {
        id: TranslatorId(55),
        target: "target",
        read_link_error: None,
        read_link_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.read_link(file),
        Err(NamespaceError::Translator(FsError::NotSymlink)),
        "non-symlink handles must not be passed to the translator's readlink operation"
    );
    assert_eq!(
        translator.read_link_calls.get(),
        0,
        "non-symlink handles must be rejected before reaching the translator"
    );
}

#[test]
fn read_link_rejects_foreign_handles_before_the_translator() {
    let translator = SymlinkTranslator {
        id: TranslatorId(56),
        target: "target",
        read_link_error: None,
        read_link_calls: Cell::new(0),
    };
    let foreign_translator = SymlinkTranslator {
        id: TranslatorId(57),
        target: "foreign-target",
        read_link_error: None,
        read_link_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let mut foreign_table = MountTable::<1>::new();
    foreign_table
        .mount("/", &foreign_translator)
        .expect("the foreign root translator should mount");
    let foreign_link = foreign_table
        .lookup("/link")
        .expect("the foreign translator should resolve its symlink");

    assert_eq!(
        table.read_link(foreign_link),
        Err(NamespaceError::InvalidHandle),
        "symlink handles from another mount table must be rejected"
    );
    assert_eq!(
        translator.read_link_calls.get(),
        0,
        "foreign symlink handles must not reach this translator"
    );
    assert_eq!(
        foreign_translator.read_link_calls.get(),
        0,
        "foreign symlink handles must not reach their owning translator"
    );
}

#[test]
fn read_link_propagates_translator_errors() {
    let translator = SymlinkTranslator {
        id: TranslatorId(58),
        target: "target",
        read_link_error: Some(FsError::Io),
        read_link_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let link = table
        .lookup("/link")
        .expect("the translator should resolve its symlink");

    assert_eq!(
        table.read_link(link),
        Err(NamespaceError::Translator(FsError::Io)),
        "the caller should receive symlink target read failures"
    );
    assert_eq!(
        translator.read_link_calls.get(),
        1,
        "a valid symlink request should reach the translator before its error is returned"
    );
}

#[test]
fn translators_without_symlink_read_support_reject_read_link_requests() {
    let translator = TestTranslator {
        id: TranslatorId(59),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let link = table
        .lookup("/symlink")
        .expect("the translator should resolve its symlink");

    assert_eq!(
        table.read_link(link),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without symlink target support should fail closed"
    );
}

#[test]
fn directory_enumeration_rejects_malformed_translator_names() {
    for entry_name in ["", ".", "..", "nested/name", "/absolute", "bad\0name"] {
        let translator = DirectoryEntryTranslator {
            id: TranslatorId(21),
            entry_name,
            read_dir_calls: Cell::new(0),
        };
        let mut table = MountTable::<1>::new();
        table
            .mount("/", &translator)
            .expect("the root translator should mount");
        let directory = table
            .lookup("/")
            .expect("the translator should resolve its root directory");

        assert_eq!(
            table.read_dir(directory, 0),
            Err(NamespaceError::InvalidDirectoryEntry),
            "malformed translator names must not be returned as directory entries"
        );
        assert_eq!(
            translator.read_dir_calls.get(),
            1,
            "a malformed entry is detected after exactly one translator response"
        );
    }
}

#[test]
fn directory_enumeration_rejects_files_before_the_translator() {
    let translator = WriteTranslator {
        id: TranslatorId(18),
        write_error: None,
        write_calls: Cell::new(0),
        read_dir_error: None,
        read_dir_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let file = table
        .lookup("/file")
        .expect("the translator should resolve the file");

    assert_eq!(
        table.read_dir(file, 0),
        Err(NamespaceError::Translator(FsError::NotDirectory)),
        "directory enumeration must reject non-directory handles"
    );
    assert_eq!(
        translator.read_dir_calls.get(),
        0,
        "a non-directory handle must be rejected before reaching the translator"
    );
}

#[test]
fn directory_enumeration_propagates_translator_errors() {
    let translator = WriteTranslator {
        id: TranslatorId(19),
        write_error: None,
        write_calls: Cell::new(0),
        read_dir_error: Some(FsError::Io),
        read_dir_calls: Cell::new(0),
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.read_dir(directory, 0),
        Err(NamespaceError::Translator(FsError::Io)),
        "the caller should receive directory enumeration errors"
    );
    assert_eq!(
        translator.read_dir_calls.get(),
        1,
        "a valid directory request should reach the translator once"
    );
}

#[test]
fn translators_without_directory_enumeration_reject_it_as_unsupported() {
    let translator = TestTranslator {
        id: TranslatorId(20),
        read_error: None,
    };
    let mut table = MountTable::<1>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    let directory = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.read_dir(directory, 0),
        Err(NamespaceError::Translator(FsError::Unsupported)),
        "translators without enumeration support should fail closed"
    );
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

struct MountBoundaryTranslator {
    id: TranslatorId,
    operation_calls: Cell<[usize; 6]>,
}

impl FilesystemTranslator for MountBoundaryTranslator {
    fn id(&self) -> TranslatorId {
        self.id
    }

    fn lookup(&self, relative_path: &str) -> Result<TranslatorNode, FsError> {
        match relative_path {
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

    fn lookup_at(&self, _: u64, _: &str) -> Result<TranslatorNode, FsError> {
        let mut calls = self.operation_calls.get();
        calls[0] += 1;
        self.operation_calls.set(calls);
        Err(FsError::NotFound)
    }

    fn create_at(&self, _: u64, _: &str, _: CreateKind) -> Result<TranslatorNode, FsError> {
        let mut calls = self.operation_calls.get();
        calls[1] += 1;
        self.operation_calls.set(calls);
        Err(FsError::NotFound)
    }

    fn unlink_at(&self, _: u64, _: &str, _: UnlinkKind) -> Result<(), FsError> {
        let mut calls = self.operation_calls.get();
        calls[2] += 1;
        self.operation_calls.set(calls);
        Err(FsError::NotFound)
    }

    fn link_at(&self, _: u64, _: u64, _: &str) -> Result<(), FsError> {
        let mut calls = self.operation_calls.get();
        calls[3] += 1;
        self.operation_calls.set(calls);
        Err(FsError::NotFound)
    }

    fn rename_at(&self, _: u64, _: &str, _: u64, _: &str) -> Result<(), FsError> {
        let mut calls = self.operation_calls.get();
        calls[4] += 1;
        self.operation_calls.set(calls);
        Err(FsError::NotFound)
    }

    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize, FsError> {
        Ok(0)
    }

    fn read_dir(&self, _: u64, _: u64) -> Result<Option<DirectoryEntry<'_>>, FsError> {
        let mut calls = self.operation_calls.get();
        calls[5] += 1;
        self.operation_calls.set(calls);
        Ok(None)
    }
}

#[test]
fn directory_handles_fail_closed_at_nested_mount_boundaries() {
    let root_translator = MountBoundaryTranslator {
        id: TranslatorId(101),
        operation_calls: Cell::new([0; 6]),
    };
    let data_translator = ChildLookupTranslator {
        id: TranslatorId(102),
        lookup_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/", &root_translator)
        .expect("the root translator should mount");
    table
        .mount("/data", &data_translator)
        .expect("the data translator should mount");
    let root = table
        .lookup("/")
        .expect("the root translator should resolve its root directory");
    let source = table
        .lookup("/file")
        .expect("the root translator should resolve its file");

    assert_eq!(
        table.lookup_at(root, "child"),
        Err(NamespaceError::MountBoundary),
        "child lookup must fail closed when a nested mount may be bypassed"
    );
    assert_eq!(
        table.create_at(root, "created", CreateKind::File),
        Err(NamespaceError::MountBoundary),
        "creation must fail closed when a nested mount may be bypassed"
    );
    assert_eq!(
        table.unlink_at(root, "removed", UnlinkKind::File),
        Err(NamespaceError::MountBoundary),
        "removal must fail closed when a nested mount may be bypassed"
    );
    assert_eq!(
        table.link_at(source, root, "alias"),
        Err(NamespaceError::MountBoundary),
        "hard-link creation must fail closed when a nested mount may be bypassed"
    );
    assert_eq!(
        table.rename_at(root, "source", root, "destination"),
        Err(NamespaceError::MountBoundary),
        "rename must fail closed when a nested mount may be bypassed"
    );
    assert_eq!(
        table.read_dir(root, 0),
        Err(NamespaceError::MountBoundary),
        "enumeration must fail closed when a nested mount may be bypassed"
    );
    assert_eq!(
        root_translator.operation_calls.get(),
        [0; 6],
        "no boundary-sensitive operation may reach the root translator"
    );
}

#[test]
fn nested_aliases_of_one_translator_fail_closed_without_mount_path_identity() {
    let translator = MountBoundaryTranslator {
        id: TranslatorId(105),
        operation_calls: Cell::new([0; 6]),
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/", &translator)
        .expect("the root translator should mount");
    table
        .mount("/data", &translator)
        .expect("the translator should support a nested alias");
    let root = table
        .lookup("/")
        .expect("the translator should resolve its root directory");

    assert_eq!(
        table.lookup_at(root, "child"),
        Err(NamespaceError::MountBoundary),
        "relative lookup must not bypass a nested alias of the same translator"
    );
    assert_eq!(
        translator.operation_calls.get(),
        [0; 6],
        "an ambiguous handle-relative operation must not reach the translator"
    );
}

#[test]
fn directory_handles_without_nested_mounts_remain_usable() {
    let root_translator = MountBoundaryTranslator {
        id: TranslatorId(103),
        operation_calls: Cell::new([0; 6]),
    };
    let data_translator = ChildLookupTranslator {
        id: TranslatorId(104),
        lookup_at_calls: Cell::new(0),
    };
    let mut table = MountTable::<2>::new();
    table
        .mount("/", &root_translator)
        .expect("the root translator should mount");
    table
        .mount("/data", &data_translator)
        .expect("the data translator should mount");
    let parent = table
        .lookup("/data/parent")
        .expect("the data translator should resolve its parent directory");

    assert_eq!(
        table.lookup_at(parent, "child").map(FsHandle::kind),
        Ok(NodeKind::File),
        "a mounted translator without deeper mounts should remain operable"
    );
    assert_eq!(
        data_translator.lookup_at_calls.get(),
        1,
        "an unblocked operation should reach its owning translator once"
    );
}

#[test]
fn capacity_two_mount_table_exercises_public_routes_and_handle_operations() {
    let alpha = TestTranslator {
        id: TranslatorId(106),
        read_error: None,
    };
    let omega = TestTranslator {
        id: TranslatorId(107),
        read_error: None,
    };
    let third = TestTranslator {
        id: TranslatorId(108),
        read_error: None,
    };
    let mut table = MountTable::<2>::new();
    assert!(table.is_empty());
    table
        .mount("/alpha", &alpha)
        .expect("the first independent mount should succeed");
    table
        .mount("/omega", &omega)
        .expect("the second independent mount should succeed");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());
    assert_eq!(
        table.mount("/alpha", &alpha),
        Err(NamespaceError::AlreadyMounted)
    );
    assert_eq!(
        table.mount("/third", &third),
        Err(NamespaceError::MountTableFull)
    );

    let empty = MountTable::<2>::new();
    assert_eq!(
        empty.lookup("/unmounted"),
        Err(NamespaceError::NoTranslator),
        "a canonical path with no owning mount should be rejected"
    );

    let alpha_directory = table
        .lookup("/alpha")
        .expect("the first translator should resolve its root");
    let alpha_file = table
        .lookup("/alpha/file")
        .expect("the first translator should resolve its file");
    let alpha_symlink = table
        .lookup("/alpha/symlink")
        .expect("the first translator should resolve its symlink");
    let omega_directory = table
        .lookup("/omega")
        .expect("the second translator should resolve its root");

    assert_eq!(
        table.lookup("/alpha/missing"),
        Err(NamespaceError::Translator(FsError::NotFound))
    );

    assert_eq!(
        table.lookup_at(alpha_directory, "child"),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.lookup_at(alpha_file, "child"),
        Err(NamespaceError::Translator(FsError::NotDirectory))
    );
    assert_eq!(
        table.create_at(alpha_directory, "new", CreateKind::File),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.create_at(alpha_file, "new", CreateKind::File),
        Err(NamespaceError::Translator(FsError::NotDirectory))
    );
    assert_eq!(
        table.unlink_at(alpha_directory, "file", UnlinkKind::File),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.unlink_at(alpha_file, "file", UnlinkKind::File),
        Err(NamespaceError::Translator(FsError::NotDirectory))
    );
    assert_eq!(
        table.link_at(alpha_file, alpha_directory, "alias"),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.link_at(alpha_file, omega_directory, "alias"),
        Err(NamespaceError::CrossTranslator)
    );
    assert_eq!(
        table.rename_at(alpha_directory, "old", alpha_directory, "new"),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.rename_at(alpha_directory, "old", omega_directory, "new"),
        Err(NamespaceError::CrossTranslator)
    );
    assert_eq!(table.read(alpha_file, 0, &mut [0; 1]), Ok(0));
    assert_eq!(
        table.read(alpha_directory, 0, &mut [0; 1]),
        Err(NamespaceError::Translator(FsError::IsDirectory))
    );
    assert_eq!(
        table.write(alpha_file, 0, b"x"),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.read_dir(alpha_directory, 0),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.read_dir(alpha_file, 0),
        Err(NamespaceError::Translator(FsError::NotDirectory))
    );
    assert_eq!(
        table.read_link(alpha_symlink),
        Err(NamespaceError::Translator(FsError::Unsupported))
    );
    assert_eq!(
        table.read_link(alpha_file),
        Err(NamespaceError::Translator(FsError::NotSymlink))
    );

    let foreign = TestTranslator {
        id: TranslatorId(109),
        read_error: None,
    };
    let mut foreign_owner = MountTable::<2>::new();
    foreign_owner
        .mount("/foreign", &foreign)
        .expect("the foreign owner should mount its translator");
    let foreign_directory = foreign_owner
        .lookup("/foreign")
        .expect("the foreign owner should resolve its directory");
    assert_eq!(
        table.link_at(alpha_file, foreign_directory, "alias"),
        Err(NamespaceError::InvalidHandle),
        "a valid source cannot be linked into an unmounted destination"
    );
    assert_eq!(
        table.rename_at(alpha_directory, "old", foreign_directory, "new"),
        Err(NamespaceError::InvalidHandle),
        "a valid source directory cannot rename into an unmounted destination"
    );

    let foreign_table = MountTable::<2>::new();
    assert_eq!(
        foreign_table.lookup_at(alpha_directory, "child"),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.read_link(alpha_symlink),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.create_at(alpha_directory, "new", CreateKind::File),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.unlink_at(alpha_directory, "file", UnlinkKind::File),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.link_at(alpha_file, alpha_directory, "alias"),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.rename_at(alpha_directory, "old", alpha_directory, "new"),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.read(alpha_file, 0, &mut [0; 1]),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.write(alpha_file, 0, b"x"),
        Err(NamespaceError::InvalidHandle)
    );
    assert_eq!(
        foreign_table.read_dir(alpha_directory, 0),
        Err(NamespaceError::InvalidHandle)
    );
}
