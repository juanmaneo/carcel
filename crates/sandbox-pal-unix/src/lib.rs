//! Unix PAL backed by rustix descriptor-relative filesystem calls.
use rustix::fs::{self, AtFlags, Mode, OFlags};
use sandbox_pal::Pal;
use sandbox_types::{NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, validate_component};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom as StdSeekFrom, Write},
    os::fd::{AsFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Unix implementation of the narrow PAL rooted at an opened directory handle.
///
/// This descriptor-relative interface is not a process security boundary and
/// does not call `chroot`; it does not prevent access to host resources by code
/// running in the same process.
pub struct UnixPal {
    root: UnixDir,
    started: std::time::Instant,
}

/// An opaque, cloneable directory handle owned by [`UnixPal`].
#[derive(Clone)]
pub struct UnixDir(Arc<OwnedFd>);

/// An opaque file handle owned by [`UnixPal`].
pub struct UnixFile(Mutex<File>);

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
        let fd = fs::openat(dir.0.as_fd(), component, flags, Mode::from_raw_mode(0o600))
            .map_err(io::Error::from)?;
        let file = File::from(fd);
        Ok(UnixFile(Mutex::new(file)))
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
        file.0.lock().unwrap_or_else(|e| e.into_inner()).read(buf)
    }
    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        let position = match position {
            PalSeekFrom::Start(offset) => StdSeekFrom::Start(offset),
            PalSeekFrom::Current(offset) => StdSeekFrom::Current(offset),
            PalSeekFrom::End(offset) => StdSeekFrom::End(offset),
        };
        file.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seek(position)
    }
    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize> {
        file.0.lock().unwrap_or_else(|e| e.into_inner()).write(buf)
    }
    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        let f = file.0.lock().unwrap_or_else(|e| e.into_inner());
        let s = fs::fstat(&*f).map_err(io::Error::from)?;
        Ok(convert_stat(s))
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
        let mut entries = fs::Dir::read_from(dir.0.as_fd()).map_err(io::Error::from)?;
        let mut names = Vec::new();
        while let Some(directory_entry) = entries.read() {
            let directory_entry = directory_entry.map_err(io::Error::from)?;
            let bytes = directory_entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let name = std::str::from_utf8(bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-UTF-8 filename is not representable by this PAL",
                )
            })?;
            names.push(name.to_owned());
        }
        Ok(names)
    }
    fn monotonic_time(&self) -> io::Result<Duration> {
        Ok(self.started.elapsed())
    }
    fn wall_time(&self) -> io::Result<SystemTime> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| UNIX_EPOCH + d)
            .map_err(io::Error::other)
    }
    fn random(&self, out: &mut [u8]) -> io::Result<()> {
        rustix::rand::getrandom(out, rustix::rand::GetRandomFlags::empty())
            .map(|_| ())
            .map_err(Into::into)
    }
}
fn convert_stat(s: fs::Stat) -> Stat {
    let kind = match s.st_mode & 0o170000 {
        0o040000 => NodeKind::Directory,
        0o100000 => NodeKind::File,
        0o120000 => NodeKind::Symlink,
        _ => NodeKind::Other,
    };
    Stat {
        object_id: ObjectId(((s.st_dev as u128) << 64) | (s.st_ino as u128)),
        kind,
        size: s.st_size.max(0) as u64,
    }
}
