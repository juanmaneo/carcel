use sandbox_fake_pal::{FakeDir, FakeFile, FakePal, FakeSocket};
use sandbox_jail::{Limits, NetworkPolicy};
use sandbox_pal::Pal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, VirtualGid,
    VirtualMode, VirtualPath, VirtualUid,
};
use sandbox_view::Sandbox;
use std::{
    io,
    net::SocketAddr,
    time::{Duration, SystemTime},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Stat,
    Write,
    ZeroWrite,
    OverReport,
    Send,
    SendOverReport,
    Recv,
    RecvOverReport,
    WallTime,
    MonotonicTime,
}

/// Test-only PAL decorator. It forwards every call to the fake PAL and fails
/// exactly one operation, so PAL-level errors can be checked through the view.
#[derive(Clone)]
struct FaultyPal {
    inner: FakePal,
    fault: Option<Fault>,
}

fn injected(operation: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("injected {operation} failure"),
    )
}

impl FaultyPal {
    fn failing_on(inner: FakePal, fault: Fault) -> Self {
        Self {
            inner,
            fault: Some(fault),
        }
    }

    fn check(&self, fault: Fault, operation: &str) -> io::Result<()> {
        if self.fault == Some(fault) {
            Err(injected(operation))
        } else {
            Ok(())
        }
    }
}

impl Pal for FaultyPal {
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
        self.check(Fault::Write, "write")?;
        if self.fault == Some(Fault::ZeroWrite) {
            return Ok(0);
        }
        if self.fault == Some(Fault::OverReport) {
            return Ok(buf.len() + 1);
        }
        self.inner.write(file, buf)
    }
    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        self.inner.seek(file, position)
    }
    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        self.check(Fault::Stat, "stat")?;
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
        self.check(Fault::MonotonicTime, "monotonic time")?;
        self.inner.monotonic_time()
    }
    fn wall_time(&self) -> io::Result<SystemTime> {
        self.check(Fault::WallTime, "wall time")?;
        self.inner.wall_time()
    }
    fn random(&self, out: &mut [u8]) -> io::Result<()> {
        self.inner.random(out)
    }
    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Socket> {
        self.inner.connect(addr)
    }
    fn send(&self, socket: &Self::Socket, buf: &[u8]) -> io::Result<usize> {
        self.check(Fault::Send, "send")?;
        if self.fault == Some(Fault::SendOverReport) {
            return Ok(buf.len() + 1);
        }
        self.inner.send(socket, buf)
    }
    fn recv(&self, socket: &Self::Socket, buf: &mut [u8]) -> io::Result<usize> {
        self.check(Fault::Recv, "recv")?;
        if self.fault == Some(Fault::RecvOverReport) {
            return Ok(buf.len() + 1);
        }
        self.inner.recv(socket, buf)
    }
}

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("fixture path should be valid")
}

fn faulty_sandbox(fault: Fault) -> Sandbox<FaultyPal> {
    let fake = FakePal::new();
    fake.insert_file("file", b"original")
        .expect("fixture file should be created");
    let mut view = Sandbox::new(
        FaultyPal::failing_on(fake, fault),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
    )
    .expect("sandbox should open the faulty PAL root");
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
    view
}

#[test]
fn open_propagates_pal_stat_failure() {
    let view = faulty_sandbox(Fault::Stat);
    let error = view
        .open(&path("/file"), OpenOptions::read_only())
        .expect_err("open should fail when the PAL cannot stat the opened file");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL stat error kind should reach the caller unchanged"
    );
}

#[test]
fn write_propagates_pal_write_failure() {
    let view = faulty_sandbox(Fault::Write);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                create: false,
                truncate: false,
            },
        )
        .expect("open should succeed because the injected fault only affects write");
    let error = view
        .write(&file, b"new")
        .expect_err("write should fail when the PAL write fails");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL write error kind should reach the caller unchanged"
    );
}

#[test]
fn write_all_propagates_pal_write_failure() {
    let view = faulty_sandbox(Fault::Write);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("open should succeed because the injected fault only affects write");
    let error = view
        .write_all(&file, b"new")
        .expect_err("write_all should fail when the PAL write fails");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL write error kind should reach the write_all caller unchanged"
    );
}

#[test]
fn write_all_rejects_zero_progress_from_the_pal() {
    let view = faulty_sandbox(Fault::ZeroWrite);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("open should succeed because the injected fault only affects write");
    let error = view
        .write_all(&file, b"new")
        .expect_err("write_all should not loop when the PAL makes no progress");
    assert_eq!(
        error.kind(),
        io::ErrorKind::WriteZero,
        "zero progress should be reported as WriteZero"
    );
}

#[test]
fn write_rejects_pal_progress_beyond_the_buffer() {
    let view = faulty_sandbox(Fault::OverReport);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("open should succeed because the injected fault only affects write");
    let error = view
        .write(&file, b"new")
        .expect_err("write should reject a PAL count larger than the buffer");
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "a PAL count above the buffer length should be reported as InvalidData"
    );
}

#[test]
fn write_all_rejects_pal_progress_beyond_the_buffer() {
    let view = faulty_sandbox(Fault::OverReport);
    let file = view
        .open(
            &path("/file"),
            OpenOptions {
                read: true,
                write: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("open should succeed because the injected fault only affects write");
    let error = view
        .write_all(&file, b"new")
        .expect_err("write_all should not advance past the end of the buffer");
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "a PAL count above the remaining length should be reported as InvalidData"
    );
}

fn peer() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 7))
}

fn faulty_network_sandbox(fault: Fault) -> Sandbox<FaultyPal> {
    let fake = FakePal::new();
    fake.listen(peer(), b"reply");
    Sandbox::new(
        FaultyPal::failing_on(fake, fault),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
    )
    .expect("sandbox should open the faulty PAL root")
    .with_network(NetworkPolicy::default().allow(peer()))
}

#[test]
fn wall_time_propagates_pal_failure() {
    let view = faulty_sandbox(Fault::WallTime);
    let error = view
        .wall_time()
        .expect_err("wall time should fail when the PAL clock fails");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL wall-clock error kind should reach the caller"
    );
}

#[test]
fn monotonic_time_propagates_pal_failure() {
    let view = faulty_sandbox(Fault::MonotonicTime);
    let error = view
        .monotonic_time()
        .expect_err("monotonic time should fail when the PAL clock fails");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL monotonic-clock error kind should reach the caller"
    );
}

#[test]
fn send_propagates_pal_send_failure() {
    let view = faulty_network_sandbox(Fault::Send);
    let socket = view
        .connect(peer())
        .expect("connect should succeed because the injected fault only affects send");
    let error = view
        .send(&socket, b"ping")
        .expect_err("send should fail when the PAL send fails");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL send error kind should reach the caller unchanged"
    );
}

#[test]
fn recv_propagates_pal_recv_failure() {
    let view = faulty_network_sandbox(Fault::Recv);
    let socket = view
        .connect(peer())
        .expect("connect should succeed because the injected fault only affects recv");
    let mut buf = [0u8; 4];
    let error = view
        .recv(&socket, &mut buf)
        .expect_err("recv should fail when the PAL recv fails");
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "the PAL recv error kind should reach the caller unchanged"
    );
}

#[test]
fn send_rejects_pal_progress_beyond_the_buffer() {
    let view = faulty_network_sandbox(Fault::SendOverReport);
    let socket = view
        .connect(peer())
        .expect("connect should succeed because the injected fault only affects send");
    let error = view
        .send(&socket, b"ping")
        .expect_err("send should reject a PAL count larger than the buffer");
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "a PAL send count above the buffer length should be reported as InvalidData"
    );
}

#[test]
fn recv_rejects_pal_progress_beyond_the_buffer() {
    let view = faulty_network_sandbox(Fault::RecvOverReport);
    let socket = view
        .connect(peer())
        .expect("connect should succeed because the injected fault only affects recv");
    let mut buf = [0u8; 4];
    let error = view
        .recv(&socket, &mut buf)
        .expect_err("recv should reject a PAL count larger than the buffer");
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "a PAL recv count above the buffer length should be reported as InvalidData"
    );
}
