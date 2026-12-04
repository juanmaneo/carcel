use sandbox_fake_pal::{FakeDir, FakeFile, FakePal, FakeSocket};
use sandbox_jail::Limits;
use sandbox_pal::Pal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, VirtualGid,
    VirtualMode, VirtualPath, VirtualUid,
};
use sandbox_view::{Sandbox, SandboxFile};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

/// How the decorator answers one write. Writes after the script is exhausted pass through.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteStep {
    /// The PAL fails the write without changing the fake.
    Fail,
    /// The PAL accepts at most this many bytes.
    Accept(usize),
}

/// Test-only PAL decorator. It forwards every call to the fake PAL and scripts the write results.
#[derive(Clone)]
struct ScriptedPal {
    inner: FakePal,
    steps: Arc<Mutex<VecDeque<WriteStep>>>,
}

impl Pal for ScriptedPal {
    type File = FakeFile;
    type Dir = FakeDir;
    type Socket = FakeSocket;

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
        let step = self
            .steps
            .lock()
            .expect("write script lock should not be poisoned")
            .pop_front();
        match step {
            Some(WriteStep::Fail) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "injected write failure",
            )),
            Some(WriteStep::Accept(limit)) => self.inner.write(file, &buf[..limit.min(buf.len())]),
            None => self.inner.write(file, buf),
        }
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

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("fixture path should be valid")
}

/// Opens `/file` for writing in a sandbox whose write budget is `max_bytes_written`.
fn writable_file(
    steps: Vec<WriteStep>,
    max_bytes_written: u64,
) -> (Sandbox<ScriptedPal>, SandboxFile<FakeFile>) {
    let fake = FakePal::new();
    fake.insert_file("file", b"")
        .expect("fixture file should be created");
    let pal = ScriptedPal {
        inner: fake,
        steps: Arc::new(Mutex::new(steps.into())),
    };
    let limits = Limits {
        max_bytes_written,
        ..Limits::default()
    };
    let mut view = Sandbox::new(
        pal,
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        limits,
    )
    .expect("sandbox should open the scripted PAL root");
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
    (view, file)
}

#[test]
fn failed_pal_write_does_not_consume_the_write_budget() {
    let (view, file) = writable_file(vec![WriteStep::Fail], 4);
    let error = view
        .write(&file, b"abcd")
        .expect_err("the first write should fail because the PAL fails it");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the injected PAL failure should reach the caller"
    );
    assert_eq!(
        view.write(&file, b"abcd")
            .expect("a write within the budget should succeed after a failed PAL write"),
        4,
        "a write that failed in the PAL should not use up the write budget"
    );
}

#[test]
fn short_pal_write_charges_only_the_bytes_accepted() {
    let (view, file) = writable_file(vec![WriteStep::Accept(2)], 4);
    assert_eq!(
        view.write(&file, b"abcd")
            .expect("the first write should be accepted for two bytes"),
        2,
        "the PAL should accept two of the four offered bytes"
    );
    assert_eq!(
        view.write(&file, b"ab")
            .expect("the remaining budget should cover the second write"),
        2,
        "a short write should charge only the two bytes the PAL accepted"
    );
}
