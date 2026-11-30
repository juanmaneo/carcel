use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_pal_unix::UnixPal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::{Sandbox, ViewConfig};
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
