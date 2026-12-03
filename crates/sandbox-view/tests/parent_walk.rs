use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::Sandbox;
use std::io;

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("test path should be valid")
}

fn metadata(kind: NodeKind, mode: u16) -> Metadata {
    Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(mode),
        acl: None,
        kind,
    }
}

fn credentials() -> Credentials {
    Credentials {
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
    }
}

#[test]
fn opening_a_file_walks_unmounted_directories_from_the_root() {
    let pal = FakePal::new();
    let root = pal.root_dir().expect("fake PAL should expose its root");
    pal.mkdir_at(&root, "data")
        .expect("fake PAL should create the directory");
    pal.insert_file("data/file", b"reachable")
        .expect("fake PAL should create the file");
    let mut sandbox = Sandbox::new(pal, credentials(), Limits::default())
        .expect("sandbox should be created over the fake PAL root");
    sandbox.set_metadata(path("/data"), metadata(NodeKind::Directory, 0o755));
    sandbox.set_metadata(path("/data/file"), metadata(NodeKind::File, 0o644));

    let file = sandbox
        .open(&path("/data/file"), OpenOptions::read_only())
        .expect("a file beneath an unmounted directory should be reachable from the root");
    let mut buf = [0_u8; 16];
    let read = sandbox
        .read(&file, &mut buf)
        .expect("the opened file should be readable");
    assert_eq!(
        &buf[..read],
        b"reachable",
        "the file opened through the walked parent should hold its PAL contents"
    );
}

#[test]
fn opening_through_a_directory_missing_from_the_pal_returns_not_found() {
    let mut sandbox = Sandbox::new(FakePal::new(), credentials(), Limits::default())
        .expect("sandbox should be created over the fake PAL root");
    sandbox.set_metadata(path("/missing"), metadata(NodeKind::Directory, 0o755));
    sandbox.set_metadata(path("/missing/file"), metadata(NodeKind::File, 0o644));

    let error = sandbox
        .open(&path("/missing/file"), OpenOptions::read_only())
        .expect_err("opening should fail when the parent directory is absent from the PAL");
    assert_eq!(
        error.kind(),
        io::ErrorKind::NotFound,
        "a parent directory missing from the PAL should surface as NotFound"
    );
}
