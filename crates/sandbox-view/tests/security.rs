use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_pal_unix::UnixPal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::{Sandbox, ViewConfig};
use std::{fs, io, time::SystemTime};

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("fixture path should be valid")
}

fn metadata(mode: u16) -> Metadata {
    Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(mode),
        acl: None,
        kind: NodeKind::File,
    }
}

fn sandbox<P: Pal>(pal: P) -> Sandbox<P> {
    let mut view = Sandbox::new(
        pal,
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
    )
    .expect("sandbox should open its root");
    for name in ["/file", "/new"] {
        view.set_metadata(
            path(name),
            Metadata {
                object_id: ObjectId(0),
                uid: VirtualUid(1000),
                gid: VirtualGid(1000),
                mode: VirtualMode::from_bits(0o600),
                acl: None,
                kind: NodeKind::File,
            },
        );
    }
    view
}

fn fake_pal() -> FakePal {
    let pal = FakePal::new();
    pal.insert_file("file", b"original")
        .expect("fixture file should be created");
    pal
}

fn limited_sandbox(limits: Limits) -> (FakePal, Sandbox<FakePal>) {
    let pal = fake_pal();
    let mut view = Sandbox::new(
        pal.clone(),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        limits,
    )
    .expect("sandbox should open the fake PAL root");
    view.set_metadata(path("/file"), metadata(0o600));
    (pal, view)
}

fn with_unix_pals(scenario: &str, acceptance: impl FnOnce(UnixPal, UnixPal)) {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("test clock should be after the epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "carcel-view-security-{scenario}-{}-{timestamp}",
        std::process::id()
    ));
    fs::create_dir(&root).expect("test should create a fresh private fixture directory");
    fs::write(root.join("file"), b"original").expect("fixture file should be created");
    let owner_pal = UnixPal::new(&root).expect("owner PAL should open the fixture");
    let other_pal = UnixPal::new(&root).expect("other PAL should open the same fixture");
    acceptance(owner_pal, other_pal);
    fs::remove_dir_all(&root).expect("fixture should be removed after closing its handles");
}

fn foreign_read<P: Pal>(owner_pal: P, other_pal: P, observe: impl Fn() -> u64) {
    let owner = sandbox(owner_pal);
    let mut other = sandbox(other_pal);
    other.hide(path("/file"));
    let file = owner
        .open(&path("/file"), OpenOptions::read_only())
        .expect("owner should open a readable handle");
    let calls_before = observe();
    let mut buffer = [0xa5; 8];
    let error = other
        .read(&file, &mut buffer)
        .expect_err("another sandbox must not read the owner's handle");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "foreign handles should be denied"
    );
    assert_eq!(
        observe(),
        calls_before,
        "foreign reads must not reach the PAL"
    );
    assert_eq!(
        buffer, [0xa5; 8],
        "foreign reads must not modify the caller's buffer"
    );
    assert_eq!(
        owner
            .read(&file, &mut buffer)
            .expect("owner should still read its handle"),
        8
    );
    assert_eq!(
        &buffer, b"original",
        "foreign reads must not advance the file cursor"
    );
}

fn foreign_write<P: Pal>(owner_pal: P, other_pal: P, observe: impl Fn() -> u64) {
    let owner = sandbox(owner_pal);
    let mut other = sandbox(other_pal);
    other.set_read_only(path("/file"));
    let file = owner
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("owner should open a writable handle");
    let calls_before = observe();
    let error = other
        .write(&file, b"tampered")
        .expect_err("another sandbox must not write the owner's handle");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "foreign handles should be denied"
    );
    assert_eq!(
        observe(),
        calls_before,
        "foreign writes must not reach the PAL"
    );
    let mut buffer = [0; 8];
    assert_eq!(
        owner
            .read(&file, &mut buffer)
            .expect("owner should still read its handle"),
        8
    );
    assert_eq!(
        &buffer, b"original",
        "foreign writes must preserve file contents and cursor"
    );
    assert_eq!(
        owner
            .write(&file, b"!")
            .expect("owner should still write its handle"),
        1
    );
}

fn invalid_options<P: Pal>(pal: P, observe: impl Fn() -> u64) {
    let view = sandbox(pal);
    for read in [false, true] {
        for create in [false, true] {
            for truncate in [false, true] {
                if read && !create && !truncate {
                    continue;
                }
                let options = OpenOptions {
                    read,
                    write: false,
                    create,
                    truncate,
                };
                for target in ["/file", "/new"] {
                    let calls_before = observe();
                    let error = view
                        .open(&path(target), options)
                        .expect_err("invalid options must fail before opening or creating a file");
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::InvalidInput,
                        "invalid options {options:?} should be rejected for {target}"
                    );
                    assert_eq!(
                        observe(),
                        calls_before,
                        "invalid options must not reach the PAL"
                    );
                }
            }
        }
    }
    let file = view
        .open(&path("/file"), OpenOptions::read_only())
        .expect("existing file should remain readable");
    let mut buffer = [0; 8];
    assert_eq!(
        view.read(&file, &mut buffer)
            .expect("original contents should remain readable"),
        8
    );
    assert_eq!(
        &buffer, b"original",
        "invalid options must not truncate existing files"
    );
    assert_eq!(
        view.open(&path("/new"), OpenOptions::read_only())
            .expect_err("invalid options must not create a missing file")
            .kind(),
        io::ErrorKind::NotFound
    );
}

fn valid_options<P: Pal>(pal: P) {
    let view = sandbox(pal);
    for read in [false, true] {
        for write in [false, true] {
            for create in [false, true] {
                for truncate in [false, true] {
                    if !write && (!read || create || truncate) {
                        continue;
                    }
                    let options = OpenOptions {
                        read,
                        write,
                        create,
                        truncate,
                    };
                    let file = view
                        .open(&path("/file"), options)
                        .expect("valid options should still open an authorized file");
                    if write {
                        assert_eq!(
                            view.write(&file, b"x")
                                .expect("writable handles should accept writes"),
                            1
                        );
                    }
                    if read {
                        view.read(&file, &mut [0; 1])
                            .expect("readable handles should accept reads");
                    }
                }
            }
        }
    }
    let created = view
        .open(
            &path("/new"),
            OpenOptions {
                write: true,
                create: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("create with write should create an authorized missing file");
    assert_eq!(
        view.write(&created, b"new")
            .expect("created file should be writable"),
        3
    );
}

#[test]
fn foreign_read_is_rejected_before_fake_pal() {
    let pal = fake_pal();
    foreign_read(pal.clone(), pal.clone(), || pal.call_count());
}

#[test]
fn foreign_read_is_rejected_with_unix_pal() {
    with_unix_pals("foreign-read", |owner, other| {
        foreign_read(owner, other, || 0)
    });
}

#[test]
fn foreign_write_is_rejected_before_fake_pal() {
    let pal = fake_pal();
    foreign_write(pal.clone(), pal.clone(), || pal.call_count());
}

#[test]
fn foreign_write_is_rejected_with_unix_pal() {
    with_unix_pals("foreign-write", |owner, other| {
        foreign_write(owner, other, || 0)
    });
}

#[test]
fn invalid_options_are_rejected_before_fake_pal() {
    let pal = fake_pal();
    invalid_options(pal.clone(), || pal.call_count());
}

#[test]
fn invalid_options_are_rejected_with_unix_pal() {
    with_unix_pals("invalid-options", |owner, _other| {
        invalid_options(owner, || 0)
    });
}

#[test]
fn valid_options_remain_supported_with_fake_pal() {
    valid_options(fake_pal());
}

#[test]
fn valid_options_remain_supported_with_unix_pal() {
    with_unix_pals("valid-options", |owner, _other| valid_options(owner));
}

#[test]
fn moving_the_owner_preserves_handle_identity() {
    let owner = sandbox(fake_pal());
    let file = owner
        .open(&path("/file"), OpenOptions::read_only())
        .expect("owner should open its file");
    let moved_owner = Box::new(owner);
    let mut buffer = [0; 8];
    assert_eq!(
        moved_owner
            .read(&file, &mut buffer)
            .expect("moving the owner must preserve access"),
        8
    );
    assert_eq!(
        &buffer, b"original",
        "moved owner should read its original file"
    );
}

#[test]
fn a_handle_outliving_its_owner_remains_foreign() {
    let pal = fake_pal();
    let owner = sandbox(pal.clone());
    let file = owner
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("owner should open its file");
    drop(owner);
    let replacement = sandbox(pal.clone());
    let calls_before = pal.call_count();
    assert_eq!(
        replacement
            .read(&file, &mut [0; 8])
            .expect_err("replacement must not inherit read access")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        replacement
            .write(&file, b"tampered")
            .expect_err("replacement must not inherit write access")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "orphaned handles must not reach the PAL through a replacement sandbox"
    );
}

#[test]
fn handle_access_modes_are_enforced_before_pal_calls() {
    let (pal, view) = limited_sandbox(Limits::default());
    let write_only = view
        .open(
            &path("/file"),
            OpenOptions {
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("write-only file should open");
    let calls_before_read = pal.call_count();
    assert_eq!(
        view.read(&write_only, &mut [0; 1])
            .expect_err("write-only handles should not be readable")
            .kind(),
        io::ErrorKind::PermissionDenied,
        "reads from write-only handles should be denied"
    );
    assert_eq!(
        pal.call_count(),
        calls_before_read,
        "denied reads from write-only handles should not reach the PAL"
    );

    let read_only = view
        .open(&path("/file"), OpenOptions::read_only())
        .expect("read-only file should open");
    let calls_before_write = pal.call_count();
    assert_eq!(
        view.write(&read_only, b"x")
            .expect_err("read-only handles should not be writable")
            .kind(),
        io::ErrorKind::PermissionDenied,
        "writes to read-only handles should be denied"
    );
    assert_eq!(
        pal.call_count(),
        calls_before_write,
        "denied writes to read-only handles should not reach the PAL"
    );
}

#[test]
fn operation_quota_rejects_reads_before_pal_calls() {
    let quota_limits = Limits {
        max_operations: 1,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let file = view
        .open(&path("/file"), OpenOptions::read_only())
        .expect("the first operation should open the file");
    let calls_before = pal.call_count();
    assert_eq!(
        view.read(&file, &mut [0; 1])
            .expect_err("the read should exceed the operation quota")
            .kind(),
        io::ErrorKind::Other,
        "operation quota exhaustion should be reported"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "operation quota failures should not reach the PAL"
    );
}

#[test]
fn open_operation_quota_rejects_before_pal_calls() {
    let quota_limits = Limits {
        max_operations: 0,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let calls_before = pal.call_count();

    assert_eq!(
        view.open(&path("/file"), OpenOptions::read_only())
            .expect_err("opening should fail when no operations are allowed")
            .kind(),
        io::ErrorKind::Other,
        "zero operation quota should reject open"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "operation quota failures should not reach the PAL"
    );
}

#[test]
fn write_operation_quota_rejects_before_pal_calls() {
    let quota_limits = Limits {
        max_operations: 1,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("the first operation should open the file");
    let calls_before = pal.call_count();

    assert_eq!(
        view.write(&file, b"x")
            .expect_err("the write should exceed the operation quota")
            .kind(),
        io::ErrorKind::Other,
        "operation quota exhaustion should reject writes"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "write operation quota failures should not reach the PAL"
    );
}

#[test]
fn open_handle_quota_rejects_additional_opens_before_pal_calls() {
    let quota_limits = Limits {
        max_open_handles: 1,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let _first = view
        .open(&path("/file"), OpenOptions::read_only())
        .expect("the first handle should fit the quota");
    let calls_before = pal.call_count();
    assert_eq!(
        view.open(&path("/file"), OpenOptions::read_only())
            .expect_err("a second live handle should exceed the quota")
            .kind(),
        io::ErrorKind::Other,
        "open handle quota exhaustion should be reported"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "handle quota failures should not reach the PAL"
    );
}

#[test]
fn oversized_files_are_rejected_after_pal_stat() {
    let quota_limits = Limits {
        max_file_size: 1,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let calls_before = pal.call_count();
    assert_eq!(
        view.open(&path("/file"), OpenOptions::read_only())
            .expect_err("files over the configured size limit should be rejected")
            .kind(),
        io::ErrorKind::FileTooLarge,
        "oversized files should report a quota error"
    );
    assert!(
        pal.call_count() > calls_before,
        "file size can only be checked after opening and statting through the PAL"
    );
}

#[test]
fn byte_write_quota_rejects_writes_before_pal_calls() {
    let quota_limits = Limits {
        max_bytes_written: 0,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("writable file should open before write quota is charged");
    let calls_before = pal.call_count();
    assert_eq!(
        view.write(&file, b"x")
            .expect_err("writes over the byte quota should be rejected")
            .kind(),
        io::ErrorKind::StorageFull,
        "write quota exhaustion should be reported"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "byte quota failures should not reach the PAL"
    );
}

#[test]
fn file_size_quota_rejects_growth_before_pal_calls() {
    let quota_limits = Limits {
        max_file_size: 8,
        ..Limits::default()
    };
    let (pal, view) = limited_sandbox(quota_limits);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("a file at the size limit should still open");
    let calls_before = pal.call_count();
    assert_eq!(
        view.write(&file, b"x")
            .expect_err("a write growing the file past its limit should fail")
            .kind(),
        io::ErrorKind::FileTooLarge,
        "file growth over the size quota should be reported"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "file size quota failures should not reach the PAL"
    );
}

#[test]
fn authorized_missing_files_propagate_pal_open_errors() {
    let pal = fake_pal();
    let mut view = sandbox(pal);
    view.set_metadata(path("/missing"), metadata(0o600));
    assert_eq!(
        view.open(&path("/missing"), OpenOptions::read_only())
            .expect_err("authorized paths absent from the PAL should fail to open")
            .kind(),
        io::ErrorKind::NotFound,
        "PAL open errors should be propagated"
    );
}

#[test]
fn missing_or_non_searchable_parent_metadata_blocks_open_before_pal_calls() {
    let pal = fake_pal();
    let root = pal.root_dir().expect("fake PAL root should open");
    pal.mkdir_at(&root, "directory")
        .expect("fixture directory should be created");
    pal.insert_file("directory/file", b"contents")
        .expect("fixture file should be created");

    for parent_metadata in [None, Some(metadata(0o600))] {
        let mut view = Sandbox::new(
            pal.clone(),
            Credentials {
                uid: VirtualUid(1000),
                gid: VirtualGid(1000),
            },
            Limits::default(),
        )
        .expect("sandbox should open the fake PAL root");
        if let Some(parent_entry) = parent_metadata {
            view.set_metadata(path("/directory"), parent_entry);
        }
        view.set_metadata(path("/directory/file"), metadata(0o600));
        let calls_before = pal.call_count();

        assert_eq!(
            view.open(&path("/directory/file"), OpenOptions::read_only())
                .expect_err("parent search access should be required")
                .kind(),
            io::ErrorKind::PermissionDenied,
            "missing or non-searchable parents should be denied"
        );
        assert_eq!(
            pal.call_count(),
            calls_before,
            "parent search denials should not reach the PAL"
        );
    }
}

#[test]
fn write_permission_denials_do_not_reach_pal_calls() {
    let (pal, mut view) = limited_sandbox(Limits::default());
    view.set_metadata(path("/file"), metadata(0o400));
    let calls_before = pal.call_count();

    assert_eq!(
        view.open(
            &path("/file"),
            OpenOptions {
                write: true,
                ..OpenOptions::EMPTY
            }
        )
        .expect_err("metadata without write permission should block opening for write")
        .kind(),
        io::ErrorKind::PermissionDenied,
        "write permission should be checked against virtual metadata"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "permission-denied writes should not reach the PAL"
    );
}

#[test]
fn opened_object_metadata_is_queryable_by_pal_identity() {
    let pal = fake_pal();
    let mut view = sandbox(pal.clone());
    let root = pal.root_dir().expect("fake PAL root should open");
    let stat = pal
        .stat_at(&root, "file", false)
        .expect("fixture file should be stat-able");
    let mut expected_metadata = metadata(0o600);
    expected_metadata.object_id = stat.object_id;

    assert_eq!(
        view.metadata_for_object(stat.object_id),
        None,
        "object metadata should be absent before an authorized open"
    );
    view.set_metadata(path("/file"), metadata(0o600));
    let file = view
        .open(&path("/file"), OpenOptions::read_only())
        .expect("authorized file should open and register its metadata");
    assert!(
        format!("{file:?}").contains("SandboxFile"),
        "public file handles should have a useful non-exhaustive debug label"
    );
    assert_eq!(
        view.metadata_for_object(stat.object_id),
        Some(expected_metadata),
        "open should associate virtual metadata with the PAL object identity"
    );
}

#[test]
fn root_paths_are_denied_before_pal_calls() {
    let (pal, mut view) = limited_sandbox(Limits::default());
    view.set_metadata(VirtualPath::root(), metadata(0o700));
    let calls_before = pal.call_count();

    assert_eq!(
        view.open(&VirtualPath::root(), OpenOptions::read_only())
            .expect_err("the virtual root is not an openable file path")
            .kind(),
        io::ErrorKind::PermissionDenied,
        "opening the root path should be denied"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "root path denials should not reach the PAL"
    );
}

#[test]
fn opening_a_mount_root_returns_not_found_without_pal_calls() {
    let pal = fake_pal();
    let mut config = ViewConfig::default();
    config.bind(path("/"), path("/mapped"));
    let mut view = Sandbox::with_config(
        pal.clone(),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
        config,
    )
    .expect("binding the fake PAL root should succeed");
    view.set_metadata(path("/mapped"), metadata(0o600));
    let calls_before = pal.call_count();

    assert_eq!(
        view.open(&path("/mapped"), OpenOptions::read_only())
            .expect_err("a mount root has no file component to open")
            .kind(),
        io::ErrorKind::NotFound,
        "opening a mount root should return NotFound"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "mount root resolution should fail before opening through the PAL"
    );
}

#[test]
fn missing_intermediate_mounted_directories_propagate_pal_errors() {
    let pal = fake_pal();
    let mut config = ViewConfig::default();
    config.bind(path("/"), path("/mapped"));
    let mut view = Sandbox::with_config(
        pal.clone(),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
        config,
    )
    .expect("binding the fake PAL root should succeed");
    view.set_metadata(path("/mapped"), metadata(0o711));
    view.set_metadata(path("/mapped/missing"), metadata(0o711));
    view.set_metadata(path("/mapped/missing/file"), metadata(0o600));

    assert_eq!(
        view.open(&path("/mapped/missing/file"), OpenOptions::read_only())
            .expect_err("missing intermediate directories should stop resolution")
            .kind(),
        io::ErrorKind::NotFound,
        "PAL directory traversal errors should propagate"
    );
}
