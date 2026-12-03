#![cfg(unix)]

use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_pal_unix::UnixPal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, Stat, VirtualGid, VirtualMode,
    VirtualPath, VirtualUid,
};
use sandbox_view::{Sandbox, ViewConfig, metadata_for};
use std::{fs, io};

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).unwrap()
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
fn credentials() -> Credentials {
    Credentials {
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
    }
}
fn write_options() -> OpenOptions {
    OpenOptions {
        read: false,
        write: true,
        create: false,
        truncate: false,
    }
}

fn policy_suite<P: Pal>(pal: P, data_dir: P::Dir) {
    let mut sandbox = Sandbox::new(pal, credentials(), Limits::default()).unwrap();
    sandbox.bind(path("/data"), data_dir, false);
    sandbox.hide(path("/secret"));
    sandbox.set_read_only(path("/data/read-only"));
    sandbox.set_metadata(path("/data"), metadata(0o711));
    sandbox.set_metadata(path("/data/allowed"), metadata(0o600));
    sandbox.set_metadata(path("/data/read-only"), metadata(0o666));
    sandbox.set_metadata(path("/data/denied"), metadata(0));

    let file = sandbox
        .open(&path("/data/allowed"), OpenOptions::read_only())
        .unwrap();
    let mut contents = [0; 16];
    let read = sandbox.read(&file, &mut contents).unwrap();
    assert_eq!(&contents[..read], b"hello sandbox");

    assert_eq!(
        sandbox
            .open(&path("/secret"), OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        sandbox
            .open(&path("/data/read-only"), write_options())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        sandbox
            .open(&path("/data/denied"), OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        VirtualPath::parse("/data/../outside").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

fn fake_fixture() -> (FakePal, sandbox_fake_pal::FakeDir) {
    let pal = FakePal::new();
    let root = pal.root_dir().unwrap();
    pal.mkdir_at(&root, "data").unwrap();
    pal.insert_file("data/allowed", b"hello sandbox").unwrap();
    pal.insert_file("data/read-only", b"immutable").unwrap();
    pal.insert_file("data/denied", b"private").unwrap();
    pal.insert_file("secret", b"hidden").unwrap();
    let data = pal.open_dir_at(&root, "data").unwrap();
    (pal, data)
}

#[test]
fn policy_suite_with_fake_pal() {
    let (pal, data) = fake_fixture();
    policy_suite(pal, data);
}

fn bwrap_config_suite<P: Pal>(pal: P) {
    let args = [
        "--bind",
        "/data",
        "/mapped",
        "--ro-bind",
        "/data",
        "/ro-mapped",
        "--hide",
        "/secret",
        "--ro",
        "/mapped",
    ]
    .map(str::to_owned);
    let config = ViewConfig::parse_bwrap_args(&args).unwrap();
    let mut sandbox = Sandbox::with_config(pal, credentials(), Limits::default(), config).unwrap();
    for directory in ["/mapped", "/ro-mapped"] {
        sandbox.set_metadata(path(directory), metadata(0o711));
        sandbox.set_metadata(path(&format!("{directory}/allowed")), metadata(0o600));
    }

    let file = sandbox
        .open(&path("/mapped/allowed"), OpenOptions::read_only())
        .unwrap();
    let mut contents = [0; 16];
    let read = sandbox.read(&file, &mut contents).unwrap();
    assert_eq!(&contents[..read], b"hello sandbox");

    assert_eq!(
        sandbox
            .open(&path("/secret"), OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    for target in ["/mapped/allowed", "/ro-mapped/allowed"] {
        assert_eq!(
            sandbox
                .open(&path(target), write_options())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn bwrap_style_config_applies_with_fake_pal() {
    let (pal, _) = fake_fixture();
    bwrap_config_suite(pal);
}

#[test]
fn bwrap_style_config_applies_with_unix_pal() {
    let root = std::env::temp_dir().join(format!("carcel-bwrap-policy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/allowed"), b"hello sandbox").unwrap();
    fs::write(root.join("secret"), b"hidden").unwrap();
    bwrap_config_suite(UnixPal::new(&root).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn bwrap_style_config_rejects_unsupported_options_and_traversal() {
    let unsupported = ["--tmpfs", "/run"].map(str::to_owned);
    assert_eq!(
        ViewConfig::parse_bwrap_args(&unsupported)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );

    let traversal = ["--bind", "../host", "/data"].map(str::to_owned);
    assert_eq!(
        ViewConfig::parse_bwrap_args(&traversal).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn denied_operations_do_not_reach_fake_pal() {
    let (pal, data) = fake_fixture();
    let mut sandbox = Sandbox::new(pal.clone(), credentials(), Limits::default()).unwrap();
    sandbox.bind(path("/data"), data, false);
    sandbox.hide(path("/secret"));
    sandbox.set_read_only(path("/data/read-only"));
    sandbox.set_metadata(path("/data/denied"), metadata(0));
    let calls_before = pal.call_count();

    assert_eq!(
        sandbox
            .open(&path("/secret"), OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        sandbox
            .open(&path("/data/read-only"), write_options())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        sandbox
            .open(&path("/data/denied"), OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(pal.call_count(), calls_before);
}

#[test]
fn policy_suite_with_unix_pal() {
    let root = std::env::temp_dir().join(format!("carcel-policy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/allowed"), b"hello sandbox").unwrap();
    fs::write(root.join("data/read-only"), b"immutable").unwrap();
    fs::write(root.join("data/denied"), b"private").unwrap();
    fs::write(root.join("secret"), b"hidden").unwrap();
    let pal = UnixPal::new(&root).unwrap();
    let root_dir = pal.root_dir().unwrap();
    let data = pal.open_dir_at(&root_dir, "data").unwrap();
    policy_suite(pal, data);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn bwrap_parser_rejects_missing_arguments_and_invalid_targets() {
    for arguments in [
        vec!["--bind"],
        vec!["--bind", "/data"],
        vec!["--ro-bind"],
        vec!["--ro-bind", "/data"],
        vec!["--hide"],
        vec!["--ro"],
        vec!["--bind", "/data", "../outside"],
        vec!["--hide", "../outside"],
    ] {
        let arguments = arguments.into_iter().map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            ViewConfig::parse_bwrap_args(&arguments)
                .expect_err("malformed directives should be rejected")
                .kind(),
            io::ErrorKind::InvalidInput,
            "malformed directive arguments should return InvalidInput"
        );
    }
}

#[test]
fn config_bind_builder_applies_bind_and_read_only_directives() {
    let (pal, _) = fake_fixture();
    let mut config = ViewConfig::default();
    config.bind("data", "/mapped").read_only("/mapped");
    let mut sandbox = Sandbox::with_config(pal.clone(), credentials(), Limits::default(), config)
        .expect("valid builder directives should construct a sandbox");
    sandbox.set_metadata(path("/mapped"), metadata(0o711));
    sandbox.set_metadata(path("/mapped/allowed"), metadata(0o600));

    let file = sandbox
        .open(&path("/mapped/allowed"), OpenOptions::read_only())
        .expect("the bound file should remain readable");
    let mut contents = [0; 16];
    let read = sandbox
        .read(&file, &mut contents)
        .expect("the bound file should be readable through the sandbox");
    assert_eq!(&contents[..read], b"hello sandbox");

    let calls_before = pal.call_count();
    assert_eq!(
        sandbox
            .open(&path("/mapped/allowed"), write_options())
            .expect_err("read-only builder directives should deny writes")
            .kind(),
        io::ErrorKind::PermissionDenied,
        "writes below a read-only path should be denied"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "read-only builder denials should not reach the PAL"
    );
}

#[test]
fn config_bind_builder_propagates_missing_and_non_directory_sources() {
    let (pal, _) = fake_fixture();
    for (source, expected_kind) in [
        ("/absent", io::ErrorKind::NotFound),
        ("/data/allowed", io::ErrorKind::NotADirectory),
    ] {
        let mut config = ViewConfig::default();
        config.bind(source, "/mapped");
        assert_eq!(
            Sandbox::with_config(pal.clone(), credentials(), Limits::default(), config)
                .err()
                .expect("unopenable bind sources should fail construction")
                .kind(),
            expected_kind,
            "bind source {source} should propagate its PAL error"
        );
    }
}

#[test]
fn metadata_conversion_preserves_every_node_kind() {
    for kind in [
        NodeKind::File,
        NodeKind::Directory,
        NodeKind::Symlink,
        NodeKind::Other,
    ] {
        let converted = metadata_for(
            Stat {
                object_id: ObjectId(42),
                kind,
                size: 7,
            },
            VirtualUid(1000),
            VirtualGid(1000),
            VirtualMode::from_bits(0o640),
        );
        assert_eq!(converted.kind, kind, "metadata should preserve {kind:?}");
        assert_eq!(converted.object_id, ObjectId(42));
        assert_eq!(converted.mode.bits(), 0o640);
    }
}

#[test]
fn read_only_bind_hide_and_read_only_builders_apply() {
    let (pal, _) = fake_fixture();
    let mut config = ViewConfig::default();
    config
        .read_only_bind("data", "/mapped")
        .hide("/secret")
        .read_only("/mapped");
    let mut sandbox = Sandbox::with_config(pal.clone(), credentials(), Limits::default(), config)
        .expect("valid read-only builder directives should construct a sandbox");
    sandbox.set_metadata(path("/mapped"), metadata(0o711));
    sandbox.set_metadata(path("/mapped/allowed"), metadata(0o600));
    sandbox.set_metadata(path("/secret"), metadata(0o600));

    let calls_before = pal.call_count();
    for denied_path in ["/mapped/allowed", "/secret"] {
        assert_eq!(
            sandbox
                .open(&path(denied_path), write_options())
                .expect_err("read-only and hidden paths should reject writes")
                .kind(),
            io::ErrorKind::PermissionDenied,
            "write access to {denied_path} should be denied"
        );
    }
    assert_eq!(
        sandbox
            .open(&path("/secret"), OpenOptions::read_only())
            .expect_err("hidden builder paths should reject reads")
            .kind(),
        io::ErrorKind::PermissionDenied,
        "hidden paths should deny reads"
    );
    assert_eq!(
        pal.call_count(),
        calls_before,
        "builder policy denials should not reach the PAL"
    );
}

#[test]
fn sandbox_construction_propagates_root_handle_errors() {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .expect("test clock should be after the epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "carcel-view-file-root-{}-{timestamp}",
        std::process::id()
    ));
    fs::write(&root, b"not a directory").expect("file root fixture should be created");
    let first_pal = UnixPal::new(&root).expect("Unix PAL should open a file root handle");
    assert_eq!(
        Sandbox::new(first_pal, credentials(), Limits::default())
            .err()
            .expect("sandbox construction should fail for a file root")
            .kind(),
        io::ErrorKind::NotADirectory,
        "new should propagate a root directory handle error"
    );

    let second_pal = UnixPal::new(&root).expect("Unix PAL should reopen the file root handle");
    assert_eq!(
        Sandbox::with_config(
            second_pal,
            credentials(),
            Limits::default(),
            ViewConfig::default()
        )
        .err()
        .expect("configured construction should fail for a file root")
        .kind(),
        io::ErrorKind::NotADirectory,
        "with_config should propagate the initial root handle error"
    );
    fs::remove_file(root).expect("file root fixture should be removed");
}

#[test]
fn config_builders_reject_invalid_paths_at_construction() {
    let (pal, _) = fake_fixture();
    let mut bind_source = ViewConfig::default();
    bind_source.bind("../escape", "/mapped");
    let mut bind_target = ViewConfig::default();
    bind_target.read_only_bind("data", "/mapped/../escape");
    let mut hide = ViewConfig::default();
    hide.hide("../secret");
    let mut read_only = ViewConfig::default();
    read_only.read_only("/data/../secret");
    for config in [bind_source, bind_target, hide, read_only] {
        assert_eq!(
            Sandbox::with_config(pal.clone(), credentials(), Limits::default(), config)
                .err()
                .expect("invalid directive paths should fail construction")
                .kind(),
            io::ErrorKind::InvalidInput,
            "invalid directive paths should be rejected with InvalidInput"
        );
    }
}
