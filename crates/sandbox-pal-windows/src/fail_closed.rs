//! Non-Windows stand-in: every constructor and operation returns `io::ErrorKind::Unsupported`.
//!
//! The real PAL depends on Win32 path, handle, and socket behaviour that only exists on Windows
//! hosts. This stand-in therefore refuses every operation rather than approximating it with the
//! host's own behaviour, so code built on a non-Windows host can never reach the host through it.

use sandbox_pal::Pal;
use sandbox_types::{OpenOptions, PalSeekFrom, Stat};
use std::{
    io,
    net::SocketAddr,
    path::Path,
    time::{Duration, SystemTime},
};

/// Placeholder PAL for hosts other than Windows. It never performs a host operation.
#[derive(Debug)]
pub struct WindowsPal;

/// Placeholder directory handle that is never produced by a successful operation.
#[derive(Clone, Debug)]
pub struct WindowsDir;

/// Placeholder file handle that is never produced by a successful operation.
#[derive(Debug)]
pub struct WindowsFile;

/// Placeholder socket that is never produced by a successful operation.
#[derive(Debug)]
pub struct WindowsSocket;

impl WindowsPal {
    /// Refuses to create a PAL because the Windows implementation is unavailable on this host.
    ///
    /// # Errors
    ///
    /// Always returns `io::ErrorKind::Unsupported`.
    pub fn new(_root: impl AsRef<Path>) -> io::Result<Self> {
        unsupported()
    }
}

fn unsupported<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the Windows PAL is only implemented on Windows hosts",
    ))
}

impl Pal for WindowsPal {
    type File = WindowsFile;
    type Dir = WindowsDir;
    type Socket = WindowsSocket;

    fn root_dir(&self) -> io::Result<Self::Dir> {
        unsupported()
    }
    fn open_at(
        &self,
        _dir: &Self::Dir,
        _component: &str,
        _options: OpenOptions,
    ) -> io::Result<Self::File> {
        unsupported()
    }
    fn open_dir_at(&self, _dir: &Self::Dir, _component: &str) -> io::Result<Self::Dir> {
        unsupported()
    }
    fn read(&self, _file: &Self::File, _buf: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }
    fn write(&self, _file: &Self::File, _buf: &[u8]) -> io::Result<usize> {
        unsupported()
    }
    fn seek(&self, _file: &Self::File, _position: PalSeekFrom) -> io::Result<u64> {
        unsupported()
    }
    fn stat(&self, _file: &Self::File) -> io::Result<Stat> {
        unsupported()
    }
    fn stat_at(&self, _dir: &Self::Dir, _component: &str, _follow: bool) -> io::Result<Stat> {
        unsupported()
    }
    fn mkdir_at(&self, _dir: &Self::Dir, _component: &str) -> io::Result<()> {
        unsupported()
    }
    fn unlink_at(&self, _dir: &Self::Dir, _component: &str, _directory: bool) -> io::Result<()> {
        unsupported()
    }
    fn rename_at(
        &self,
        _old_dir: &Self::Dir,
        _old_component: &str,
        _new_dir: &Self::Dir,
        _new_component: &str,
    ) -> io::Result<()> {
        unsupported()
    }
    fn read_dir(&self, _dir: &Self::Dir) -> io::Result<Vec<String>> {
        unsupported()
    }
    fn sleep(&self, _duration: Duration) -> io::Result<()> {
        unsupported()
    }
    fn monotonic_time(&self) -> io::Result<Duration> {
        unsupported()
    }
    fn wall_time(&self) -> io::Result<SystemTime> {
        unsupported()
    }
    fn random(&self, _out: &mut [u8]) -> io::Result<()> {
        unsupported()
    }
    fn connect(&self, _addr: SocketAddr) -> io::Result<Self::Socket> {
        unsupported()
    }
    fn send(&self, _socket: &Self::Socket, _buf: &[u8]) -> io::Result<usize> {
        unsupported()
    }
    fn recv(&self, _socket: &Self::Socket, _buf: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }
}
