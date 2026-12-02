use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_pal_unix::UnixPal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::Sandbox;
use std::{fs, io, time::SystemTime};

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("fixture path should be valid")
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
