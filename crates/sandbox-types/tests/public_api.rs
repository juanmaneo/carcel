use sandbox_types::{
    Access, Acl, AclEntry, AclSubject, Credentials, Metadata, NodeKind, ObjectId, OpenOptions,
    PalSeekFrom, Stat, VirtualGid, VirtualMode, VirtualPath, VirtualUid, validate_component,
};
use std::{
    collections::HashSet,
    fmt::{self, Write as _},
};

#[test]
fn public_value_types_and_mode_operations_are_usable() {
    let object_id = ObjectId(42);
    assert_eq!(object_id, ObjectId(42));
    assert_ne!(object_id, ObjectId(43));
    let mut ids = HashSet::new();
    ids.insert(object_id);
    assert!(ids.contains(&ObjectId(42)));

    assert_eq!(VirtualUid::default(), VirtualUid(0));
    assert_eq!(VirtualGid::default(), VirtualGid(0));
    let uid = VirtualUid(1001);
    let gid = VirtualGid(1002);

    assert_eq!(VirtualMode::NONE.bits(), 0);
    assert_eq!(VirtualMode::READ.bits(), 0b100);
    assert_eq!(VirtualMode::WRITE.bits(), 0b010);
    assert_eq!(VirtualMode::EXECUTE.bits(), 0b001);
    assert_eq!(
        (VirtualMode::READ | VirtualMode::WRITE | VirtualMode::EXECUTE).bits(),
        0b111,
    );
    assert_eq!(VirtualMode::from_bits(0xffff).bits(), 0o7777);
    assert_eq!(VirtualMode::from_bits(0o640), VirtualMode(0o640));

    let acl = Acl {
        entries: vec![
            AclEntry {
                subject: AclSubject::User(uid),
                permissions: VirtualMode::READ | VirtualMode::WRITE,
            },
            AclEntry {
                subject: AclSubject::Group(gid),
                permissions: VirtualMode::READ,
            },
            AclEntry {
                subject: AclSubject::Everyone,
                permissions: VirtualMode::NONE,
            },
        ],
    };
    assert_eq!(acl.entries.len(), 3);
    assert_eq!(Acl::default().entries, Vec::<AclEntry>::new());

    let metadata = Metadata {
        object_id,
        uid,
        gid,
        mode: VirtualMode::from_bits(0o640),
        acl: Some(acl.clone()),
        kind: NodeKind::File,
    };
    assert_eq!(metadata.acl, Some(acl));
    assert_eq!(metadata.kind, NodeKind::File);
    assert_eq!(
        Credentials { uid, gid },
        Credentials {
            uid: VirtualUid(1001),
            gid: VirtualGid(1002),
        }
    );

    let stat = Stat {
        object_id,
        kind: NodeKind::Directory,
        size: 17,
    };
    assert_eq!(stat.kind, NodeKind::Directory);
    assert_eq!(stat.size, 17);
    assert_eq!(NodeKind::Symlink, NodeKind::Symlink);
    assert_eq!(NodeKind::Other, NodeKind::Other);

    assert_eq!(PalSeekFrom::Start(9), PalSeekFrom::Start(9));
    assert_eq!(PalSeekFrom::Current(-2), PalSeekFrom::Current(-2));
    assert_eq!(PalSeekFrom::End(3), PalSeekFrom::End(3));
    assert_eq!(Access::Read, Access::Read);
    assert_eq!(Access::Write, Access::Write);
    assert_eq!(Access::Execute, Access::Execute);

    assert_eq!(OpenOptions::EMPTY, OpenOptions::default());
    assert_eq!(
        OpenOptions::read_only(),
        OpenOptions {
            read: true,
            write: false,
            create: false,
            truncate: false,
        }
    );
}

#[test]
fn virtual_paths_normalize_and_expose_safe_components() {
    let root = VirtualPath::root();
    assert!(root.is_root());
    assert!(root.components().is_empty());
    assert_eq!(root.to_string(), "/");
    assert_eq!(root.parent(), None);
    assert_eq!(root.file_name(), None);
    assert_eq!(root.prefix(0), Some(VirtualPath::root()));
    assert_eq!(root.prefix(1), None);
    assert!(root.starts_with(&root));
    assert_eq!(root.strip_prefix(&root), Some([].as_slice()));
    assert_eq!(VirtualPath::default(), root);

    let parsed = VirtualPath::parse("///alpha/./beta//gamma/").unwrap();
    assert_eq!(
        parsed.components(),
        &["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()]
    );
    assert!(!parsed.is_root());
    assert_eq!(parsed.to_string(), "/alpha/beta/gamma");
    assert_eq!(parsed.file_name(), Some("gamma"));
    assert_eq!(parsed.parent().unwrap().to_string(), "/alpha/beta");
    assert!(parsed.starts_with(&VirtualPath::parse("alpha/beta").unwrap()));
    assert!(!parsed.starts_with(&VirtualPath::parse("alpha/gamma").unwrap()));
    assert_eq!(
        parsed.strip_prefix(&VirtualPath::parse("alpha").unwrap()),
        Some(["beta".to_owned(), "gamma".to_owned()].as_slice())
    );
    assert_eq!(
        parsed.strip_prefix(&VirtualPath::parse("beta").unwrap()),
        None
    );
    assert_eq!(parsed.prefix(2).unwrap().to_string(), "/alpha/beta");
    assert_eq!(parsed.prefix(3), Some(parsed.clone()));
    assert_eq!(parsed.prefix(4), None);

    let empty = VirtualPath::parse("").unwrap();
    assert!(empty.is_root());
    assert_eq!(VirtualPath::parse(".").unwrap(), root);
}

#[test]
fn virtual_paths_reject_invalid_input() {
    for path in ["a\0b", "../escape", "a/../escape"] {
        assert_eq!(
            VirtualPath::parse(path).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
            "path should be rejected: {path:?}",
        );
    }
    let long_component = "x".repeat(256);
    assert_eq!(
        VirtualPath::parse(&long_component).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    for component in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
        assert_eq!(
            validate_component(component).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
            "component should be rejected: {component:?}",
        );
    }
    validate_component("ordinary-name").unwrap();
}

struct FailAfterWrites {
    successful_writes_remaining: usize,
}

impl fmt::Write for FailAfterWrites {
    fn write_str(&mut self, _text: &str) -> fmt::Result {
        if self.successful_writes_remaining == 0 {
            Err(fmt::Error)
        } else {
            self.successful_writes_remaining -= 1;
            Ok(())
        }
    }
}

#[test]
fn virtual_path_display_propagates_a_formatter_error() {
    let path = VirtualPath::parse("alpha/beta").unwrap();
    let mut writer = FailAfterWrites {
        successful_writes_remaining: 0,
    };

    assert!(write!(&mut writer, "{path}").is_err());
}

#[test]
fn lock_unpoisoned_returns_the_guard_after_a_holder_panicked() {
    let shared = std::sync::Mutex::new(7_u32);
    let poisoning = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = shared.lock();
        panic!("poison the mutex while holding it");
    }));
    assert!(
        poisoning.is_err(),
        "the holder must panic so the mutex is poisoned"
    );
    assert!(
        shared.is_poisoned(),
        "the mutex should be poisoned before recovery"
    );
    assert_eq!(
        *sandbox_types::lock_unpoisoned(&shared),
        7,
        "the guard should expose the value after poisoning"
    );
}

#[test]
fn lock_unpoisoned_locks_a_healthy_mutex() {
    let shared = std::sync::Mutex::new(String::from("ready"));
    sandbox_types::lock_unpoisoned(&shared).push_str("-locked");
    assert_eq!(
        *sandbox_types::lock_unpoisoned(&shared),
        "ready-locked",
        "a healthy mutex should be lockable and mutable"
    );
}
