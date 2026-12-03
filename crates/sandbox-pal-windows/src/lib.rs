//! Windows PAL placeholder. No operations are implemented yet; construction fails closed.
use sandbox_pal::Pal;
use sandbox_types::{OpenOptions, PalSeekFrom, Stat};
use std::{
    io,
    time::{Duration, SystemTime},
};

pub struct WindowsPal;
pub struct WindowsFile;
#[derive(Clone)]
pub struct WindowsDir;

impl WindowsPal {
    pub fn new() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows PAL is not implemented; sandbox construction is unavailable",
        ))
    }
}

impl Pal for WindowsPal {
    type File = WindowsFile;
    type Dir = WindowsDir;
    fn root_dir(&self) -> io::Result<Self::Dir> {
        unsupported()
    }
    fn open_at(&self, _: &Self::Dir, _: &str, _: OpenOptions) -> io::Result<Self::File> {
        unsupported()
    }
    fn open_dir_at(&self, _: &Self::Dir, _: &str) -> io::Result<Self::Dir> {
        unsupported()
    }
    fn sleep(&self, _: Duration) -> io::Result<()> {
        unsupported()
    }
    fn read(&self, _: &Self::File, _: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }
    fn write(&self, _: &Self::File, _: &[u8]) -> io::Result<usize> {
        unsupported()
    }
    fn seek(&self, _: &Self::File, _: PalSeekFrom) -> io::Result<u64> {
        unsupported()
    }
    fn stat(&self, _: &Self::File) -> io::Result<Stat> {
        unsupported()
    }
    fn stat_at(&self, _: &Self::Dir, _: &str, _: bool) -> io::Result<Stat> {
        unsupported()
    }
    fn mkdir_at(&self, _: &Self::Dir, _: &str) -> io::Result<()> {
        unsupported()
    }
    fn unlink_at(&self, _: &Self::Dir, _: &str, _: bool) -> io::Result<()> {
        unsupported()
    }
    fn rename_at(&self, _: &Self::Dir, _: &str, _: &Self::Dir, _: &str) -> io::Result<()> {
        unsupported()
    }
    fn read_dir(&self, _: &Self::Dir) -> io::Result<Vec<String>> {
        unsupported()
    }
    fn monotonic_time(&self) -> io::Result<Duration> {
        unsupported()
    }
    fn wall_time(&self) -> io::Result<SystemTime> {
        unsupported()
    }
    fn random(&self, _: &mut [u8]) -> io::Result<()> {
        unsupported()
    }
}
fn unsupported<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows PAL operation is not implemented",
    ))
}
