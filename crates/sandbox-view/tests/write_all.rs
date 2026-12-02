use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::Sandbox;

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("fixture path should be valid")
}

#[test]
fn write_all_issues_one_pal_write_per_full_write_and_none_for_empty_input() {
    let fake = FakePal::new();
    fake.insert_file("file", b"original")
        .expect("fixture file should be created");
    let credentials = Credentials {
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
    };
    let mut view = Sandbox::new(fake.clone(), credentials, Limits::default())
        .expect("sandbox should open the fake root");
    view.set_metadata(
        path("/file"),
        Metadata {
            object_id: ObjectId(0),
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
            mode: VirtualMode::from_bits(0o600),
            acl: None,
            kind: NodeKind::File,
        },
    );
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("the owner should open the file for writing");

    let before_empty = fake.call_count();
    view.write_all(&file, b"")
        .expect("an empty write_all should succeed");
    assert_eq!(
        fake.call_count(),
        before_empty,
        "an empty write_all should not reach the PAL"
    );

    let before_full = fake.call_count();
    view.write_all(&file, b"new")
        .expect("a fully accepted write_all should succeed");
    assert_eq!(
        fake.call_count() - before_full,
        1,
        "a fully accepted write_all should use exactly one PAL write"
    );
}
