use sandbox_broker::{Broker, BrokerError, HandleId, MAX_IO_BYTES};
use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, VirtualGid,
    VirtualMode, VirtualPath, VirtualUid,
};
use sandbox_view::Sandbox;
use std::{collections::HashSet, io, net::SocketAddr, time::Duration, time::SystemTime};

/// Delegates every call to a [`FakePal`] except `write`, which claims `extra` more bytes than
/// were offered. Models a host PAL that breaks its contract.
#[derive(Clone)]
struct OverReportingPal {
    inner: FakePal,
    extra: usize,
}

impl Pal for OverReportingPal {
    type File = <FakePal as Pal>::File;
    type Dir = <FakePal as Pal>::Dir;
    type Socket = <FakePal as Pal>::Socket;

    fn root_dir(&self) -> io::Result<Self::Dir> {
        self.inner.root_dir()
    }

    fn open_at(
        &self,
        dir: &Self::Dir,
        component: &str,
        options: OpenOptions,
    ) -> io::Result<Self::File> {
        self.inner.open_at(dir, component, options)
    }

    fn open_dir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<Self::Dir> {
        self.inner.open_dir_at(dir, component)
    }

    fn read(&self, file: &Self::File, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(file, buf)
    }

    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(file, buf)?;
        buf.len()
            .checked_add(self.extra)
            .ok_or_else(|| io::Error::other("test overflow"))
    }

    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        self.inner.seek(file, position)
    }

    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        self.inner.stat(file)
    }

    fn stat_at(&self, dir: &Self::Dir, component: &str, follow: bool) -> io::Result<Stat> {
        self.inner.stat_at(dir, component, follow)
    }

    fn mkdir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<()> {
        self.inner.mkdir_at(dir, component)
    }

    fn unlink_at(&self, dir: &Self::Dir, component: &str, directory: bool) -> io::Result<()> {
        self.inner.unlink_at(dir, component, directory)
    }

    fn rename_at(
        &self,
        old_dir: &Self::Dir,
        old_component: &str,
        new_dir: &Self::Dir,
        new_component: &str,
    ) -> io::Result<()> {
        self.inner
            .rename_at(old_dir, old_component, new_dir, new_component)
    }

    fn read_dir(&self, dir: &Self::Dir) -> io::Result<Vec<String>> {
        self.inner.read_dir(dir)
    }

    fn sleep(&self, duration: Duration) -> io::Result<()> {
        self.inner.sleep(duration)
    }

    fn monotonic_time(&self) -> io::Result<Duration> {
        self.inner.monotonic_time()
    }

    fn wall_time(&self) -> io::Result<SystemTime> {
        self.inner.wall_time()
    }

    fn random(&self, out: &mut [u8]) -> io::Result<()> {
        self.inner.random(out)
    }

    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Socket> {
        self.inner.connect(addr)
    }

    fn send(&self, socket: &Self::Socket, buf: &[u8]) -> io::Result<usize> {
        self.inner.send(socket, buf)
    }

    fn recv(&self, socket: &Self::Socket, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.recv(socket, buf)
    }
}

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

fn fixture() -> FakePal {
    let pal = FakePal::new();
    pal.insert_file("file", b"hello").expect("fixture file");
    pal.insert_file("ro", b"fixed").expect("fixture file");
    pal
}

fn view_over<P: Pal>(pal: P, limits: Limits) -> Sandbox<P> {
    let mut view = Sandbox::new(
        pal,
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
    view
}

fn setup(limits: Limits, max_handles: u32) -> (FakePal, Broker<FakePal>) {
    let pal = fixture();
    let view = view_over(pal.clone(), limits);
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
fn denied_open_does_not_consume_the_only_slot() {
    let (_, mut broker) = setup(Limits::default(), 1);
    denied(
        broker
            .open("/secret/token", OpenOptions::read_only())
            .expect_err("hidden"),
    );
    broker
        .open("/file", OpenOptions::read_only())
        .expect("the slot must still be available after a denied open");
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
fn ids_outside_the_issued_form_are_invalid() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let id = broker
        .open("/file", OpenOptions::read_only())
        .expect("open");
    let foreign_high_bits = HandleId::from_raw(id.as_raw() | (1 << 40));
    assert!(matches!(
        broker.read(foreign_high_bits, 1),
        Err(BrokerError::InvalidHandle)
    ));
    assert!(matches!(
        broker.read(HandleId::from_raw(id.as_raw() + 1), 1),
        Err(BrokerError::InvalidHandle)
    ));
    assert_eq!(
        broker.read(id, 1).expect("the issued id stays valid").len(),
        1,
        "rejecting foreign ids must not disturb live handles"
    );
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
fn exhausted_slot_generations_retire_into_table_full() {
    let (_, mut broker) = setup(
        Limits {
            max_operations: u64::MAX,
            ..Limits::default()
        },
        1,
    );
    // A slot carries generations 0 through u16::MAX, so one slot issues 65 536 distinct IDs.
    let mut issued = HashSet::new();
    for cycle in 0..=u64::from(u16::MAX) {
        let id = broker
            .open("/file", OpenOptions::read_only())
            .expect("open within the generation space");
        assert!(
            issued.insert(id),
            "cycle {cycle}: id {id:?} must not be issued twice"
        );
        broker.close(id).expect("close");
    }
    assert!(
        matches!(
            broker.open("/file", OpenOptions::read_only()),
            Err(BrokerError::TableFull)
        ),
        "a retired slot must not be reissued; the session should report a full table"
    );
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
fn pal_overreporting_a_write_is_an_invalid_data_error() {
    let pal = fixture();
    let view = view_over(
        OverReportingPal {
            inner: pal.clone(),
            extra: 1,
        },
        Limits::default(),
    );
    let mut broker = Broker::new(view, 2);
    let id = broker.open("/file", rw()).expect("open");
    match broker.write(id, b"ab") {
        Err(BrokerError::Io(source)) => assert_eq!(
            source.kind(),
            io::ErrorKind::InvalidData,
            "a PAL claiming more bytes than offered must be rejected"
        ),
        other => panic!("expected InvalidData for an overreporting PAL, got {other:?}"),
    }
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
