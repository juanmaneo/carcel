use sandbox_broker::{Broker, BrokerError, MAX_IO_BYTES};
use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::Sandbox;
use std::io;

fn meta() -> Metadata {
    Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(0o600),
        acl: None,
        kind: NodeKind::File,
    }
}

fn setup(limits: Limits, max_handles: usize) -> (FakePal, Broker<FakePal>) {
    let pal = FakePal::new();
    pal.insert_file("file", b"hello").expect("fixture file");
    pal.insert_file("ro", b"fixed").expect("fixture file");
    let mut view = Sandbox::new(
        pal.clone(),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        limits,
    )
    .expect("sandbox root");
    for name in ["/file", "/ro"] {
        view.set_metadata(VirtualPath::parse(name).expect("path"), meta());
    }
    view.set_metadata(VirtualPath::parse("/secret/token").expect("path"), meta());
    view.hide(VirtualPath::parse("/secret").expect("path"));
    view.set_read_only(VirtualPath::parse("/ro").expect("path"));
    (pal, Broker::new(view, max_handles))
}

fn rw() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        ..OpenOptions::EMPTY
    }
}

fn denied(error: BrokerError) {
    match error {
        BrokerError::Io(source) => assert_eq!(source.kind(), io::ErrorKind::PermissionDenied),
        other => panic!("expected permission denied, got {other}"),
    }
}

#[test]
fn reads_and_writes_an_allowed_file() {
    let (_, mut broker) = setup(Limits::default(), 4);
    let id = broker.open("/file", rw()).expect("open should succeed");
    assert_eq!(broker.read(id, 16).expect("read"), b"hello");
    assert_eq!(broker.write(id, b"!").expect("write"), 1);
    broker.close(id).expect("close");
}

#[test]
fn denials_never_reach_the_pal() {
    let (pal, mut broker) = setup(Limits::default(), 4);
    let before = pal.call_count();
    denied(
        broker
            .open("/secret/token", OpenOptions::read_only())
            .expect_err("hidden"),
    );
    denied(broker.open("/ro", rw()).expect_err("read-only"));
    assert!(matches!(
        broker.open("/a/../b", OpenOptions::read_only()),
        Err(BrokerError::Io(_))
    ));
    assert_eq!(pal.call_count(), before, "denials must not reach the PAL");
}

#[test]
fn stale_and_invalid_handles_are_rejected() {
    let (_, mut broker) = setup(Limits::default(), 1);
    let first = broker
        .open("/file", OpenOptions::read_only())
        .expect("open");
    broker.close(first).expect("close");
    let second = broker
        .open("/file", OpenOptions::read_only())
        .expect("reopen");
    assert_ne!(first, second, "closed id must not be reissued");
    assert!(matches!(
        broker.read(first, 1),
        Err(BrokerError::InvalidHandle)
    ));
    assert!(matches!(
        broker.write(first, b"x"),
        Err(BrokerError::InvalidHandle)
    ));
    assert!(matches!(
        broker.close(first),
        Err(BrokerError::InvalidHandle)
    ));
}

#[test]
fn access_mode_violations_surface_as_io_errors() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let readable = broker
        .open("/file", OpenOptions::read_only())
        .expect("open");
    let writable = broker
        .open(
            "/file",
            OpenOptions {
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("open");
    denied(
        broker
            .write(readable, b"x")
            .expect_err("write on read-only handle"),
    );
    denied(
        broker
            .read(writable, 1)
            .expect_err("read on write-only handle"),
    );
}

#[test]
fn table_is_bounded() {
    let (_, mut broker) = setup(Limits::default(), 1);
    broker
        .open("/file", OpenOptions::read_only())
        .expect("open");
    assert!(matches!(
        broker.open("/file", OpenOptions::read_only()),
        Err(BrokerError::TableFull)
    ));
}

#[test]
fn oversized_requests_are_rejected() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let id = broker.open("/file", rw()).expect("open");
    assert!(matches!(
        broker.read(id, MAX_IO_BYTES + 1),
        Err(BrokerError::TooLarge)
    ));
    let big = vec![0; MAX_IO_BYTES + 1];
    assert!(matches!(broker.write(id, &big), Err(BrokerError::TooLarge)));
}

#[test]
fn quota_errors_propagate() {
    let limits = Limits {
        max_operations: 1,
        ..Limits::default()
    };
    let (_, mut broker) = setup(limits, 2);
    let id = broker
        .open("/file", OpenOptions::read_only())
        .expect("open");
    assert!(matches!(broker.read(id, 1), Err(BrokerError::Io(_))));
}

#[test]
fn dropping_the_broker_releases_handles() {
    let (_, mut broker) = setup(Limits::default(), 2);
    broker
        .open("/file", OpenOptions::read_only())
        .expect("open");
    drop(broker);
}
