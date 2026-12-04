//! Unix PAL backed by rustix descriptor-relative filesystem calls and std TCP streams.
use rustix::fs::{self, AtFlags, Mode, OFlags};
use sandbox_pal::Pal;
use sandbox_types::{
    NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, lock_unpoisoned, validate_component,
};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom as StdSeekFrom, Write},
    net::{SocketAddr, TcpStream},
    os::fd::{AsFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

/// Unix implementation of the narrow PAL rooted at an opened directory handle.
///
/// This descriptor-relative interface is not a process security boundary and
/// does not call `chroot`; it does not prevent access to host resources by code
/// running in the same process.
#[derive(Debug)]
pub struct UnixPal {
    root: UnixDir,
    started: std::time::Instant,
}

/// An opaque, cloneable directory handle owned by [`UnixPal`].
#[derive(Clone, Debug)]
pub struct UnixDir(Arc<OwnedFd>);

/// An opaque file handle owned by [`UnixPal`].
#[derive(Debug)]
pub struct UnixFile(Mutex<File>);

/// An opaque connected socket owned by [`UnixPal`]. Dropping it closes the connection.
#[derive(Debug)]
pub struct UnixSocket(TcpStream);

impl UnixPal {
    /// Opens the directory that acts as this PAL's virtual root.
    ///
    /// Opening the root does not enter a process chroot or establish an OS
    /// security boundary.
    ///
    /// # Errors
    ///
    /// Returns the operating-system error if `root` cannot be opened as a file.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(root)?;
        let fd: OwnedFd = file.into();
        Ok(Self {
            root: UnixDir(Arc::new(fd)),
            started: std::time::Instant::now(),
        })
    }
}
impl Pal for UnixPal {
    type File = UnixFile;
    type Dir = UnixDir;
    type Socket = UnixSocket;
    fn root_dir(&self) -> io::Result<Self::Dir> {
        fs::openat(
            self.root.0.as_fd(),
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(|fd| UnixDir(Arc::new(fd)))
        .map_err(Into::into)
    }
    fn open_at(
        &self,
        dir: &Self::Dir,
        component: &str,
        options: OpenOptions,
    ) -> io::Result<Self::File> {
        validate_component(component)?;
        let mut flags = OFlags::CLOEXEC | OFlags::NOFOLLOW;
        flags |= match (options.read, options.write) {
            (true, true) => OFlags::RDWR,
            (false, true) => OFlags::WRONLY,
            _ => OFlags::RDONLY,
        };
        if options.create {
            flags |= OFlags::CREATE;
        }
        if options.truncate {
            flags |= OFlags::TRUNC;
        }
        fs::openat(dir.0.as_fd(), component, flags, Mode::from_raw_mode(0o600))
            .map_err(io::Error::from)
            .map(|fd| UnixFile(Mutex::new(File::from(fd))))
    }
    fn open_dir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<Self::Dir> {
        validate_component(component)?;
        fs::openat(
            dir.0.as_fd(),
            component,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map(|fd| UnixDir(Arc::new(fd)))
        .map_err(Into::into)
    }
    fn read(&self, file: &Self::File, buf: &mut [u8]) -> io::Result<usize> {
        lock_unpoisoned(&file.0).read(buf)
    }
    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        let position = match position {
            PalSeekFrom::Start(offset) => StdSeekFrom::Start(offset),
            PalSeekFrom::Current(offset) => StdSeekFrom::Current(offset),
            PalSeekFrom::End(offset) => StdSeekFrom::End(offset),
        };
        lock_unpoisoned(&file.0).seek(position)
    }
    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize> {
        lock_unpoisoned(&file.0).write(buf)
    }
    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        fs::fstat(&*lock_unpoisoned(&file.0))
            .map(convert_stat)
            .map_err(Into::into)
    }
    fn stat_at(&self, dir: &Self::Dir, component: &str, follow: bool) -> io::Result<Stat> {
        validate_component(component)?;
        let flags = if follow {
            AtFlags::empty()
        } else {
            AtFlags::SYMLINK_NOFOLLOW
        };
        fs::statat(dir.0.as_fd(), component, flags)
            .map(convert_stat)
            .map_err(Into::into)
    }
    fn mkdir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<()> {
        validate_component(component)?;
        fs::mkdirat(dir.0.as_fd(), component, Mode::from_raw_mode(0o700)).map_err(Into::into)
    }
    fn unlink_at(&self, dir: &Self::Dir, component: &str, directory: bool) -> io::Result<()> {
        validate_component(component)?;
        fs::unlinkat(
            dir.0.as_fd(),
            component,
            if directory {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            },
        )
        .map_err(Into::into)
    }
    fn rename_at(
        &self,
        old_dir: &Self::Dir,
        old: &str,
        new_dir: &Self::Dir,
        new: &str,
    ) -> io::Result<()> {
        validate_component(old)?;
        validate_component(new)?;
        fs::renameat(old_dir.0.as_fd(), old, new_dir.0.as_fd(), new).map_err(Into::into)
    }
    fn read_dir(&self, dir: &Self::Dir) -> io::Result<Vec<String>> {
        fs::Dir::read_from(dir.0.as_fd())
            .map_err(io::Error::from)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map_err(io::Error::from).and_then(visible_name))
                    .collect::<io::Result<Vec<Option<String>>>>()
            })
            .map(|names| names.into_iter().flatten().collect())
    }
    fn sleep(&self, duration: Duration) -> io::Result<()> {
        std::thread::sleep(duration);
        Ok(())
    }
    fn monotonic_time(&self) -> io::Result<Duration> {
        Ok(self.started.elapsed())
    }
    fn wall_time(&self) -> io::Result<SystemTime> {
        Ok(SystemTime::now())
    }
    fn random(&self, out: &mut [u8]) -> io::Result<()> {
        // Unlike rustix's Linux-only getrandom, the device also works on macOS.
        // read_exact prevents a short read from being reported as success.
        File::open("/dev/urandom").and_then(|mut device| device.read_exact(out))
    }
    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Socket> {
        TcpStream::connect(addr)
            .map(UnixSocket)
            .map_err(|err| io::Error::new(err.kind(), format!("connect to {addr}: {err}")))
    }
    fn send(&self, socket: &Self::Socket, buf: &[u8]) -> io::Result<usize> {
        (&socket.0).write(buf)
    }
    fn recv(&self, socket: &Self::Socket, buf: &mut [u8]) -> io::Result<usize> {
        (&socket.0).read(buf)
    }
}

/// Returns the entry name, or `None` for the `.` and `..` entries that the PAL hides.
///
/// Names must be UTF-8 because the PAL interface exposes `String`s; a non-UTF-8
/// name is reported as an error rather than silently dropped.
fn visible_name(entry: fs::DirEntry) -> io::Result<Option<String>> {
    let bytes = entry.file_name().to_bytes();
    if bytes == b"." || bytes == b".." {
        return Ok(None);
    }
    std::str::from_utf8(bytes)
        .map(|name| Some(name.to_owned()))
        .map_err(non_utf8_name)
}

fn non_utf8_name(_: std::str::Utf8Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "non-UTF-8 filename is not representable by this PAL",
    )
}

fn convert_stat(s: fs::Stat) -> Stat {
    let kind = match s.st_mode & 0o170000 {
        0o040000 => NodeKind::Directory,
        0o100000 => NodeKind::File,
        0o120000 => NodeKind::Symlink,
        _ => NodeKind::Other,
    };
    // Widen signed and unsigned device IDs without losing bits before packing.
    let device = u128::from_ne_bytes((i128::from(s.st_dev) << 64).to_ne_bytes());
    Stat {
        object_id: ObjectId(device | u128::from(s.st_ino)),
        kind,
        // `max(0)` makes the value non-negative, so `unsigned_abs` is the identity.
        size: s.st_size.max(0).unsigned_abs(),
    }
}
