use sandbox_types::{OpenOptions, PalSeekFrom, Stat};
use std::{
    io,
    time::{Duration, SystemTime},
};

/// Narrow host interface. Path methods accept one component relative to an opaque directory handle.
pub trait Pal: Send + Sync + 'static {
    type File: Send + Sync + 'static;
    type Dir: Clone + Send + Sync + 'static;

    fn root_dir(&self) -> io::Result<Self::Dir>;
    fn open_at(
        &self,
        dir: &Self::Dir,
        component: &str,
        options: OpenOptions,
    ) -> io::Result<Self::File>;
    fn open_dir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<Self::Dir>;
    fn read(&self, file: &Self::File, buf: &mut [u8]) -> io::Result<usize>;
    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize>;
    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64>;
    fn stat(&self, file: &Self::File) -> io::Result<Stat>;
    fn stat_at(&self, dir: &Self::Dir, component: &str, follow: bool) -> io::Result<Stat>;
    fn mkdir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<()>;
    fn unlink_at(&self, dir: &Self::Dir, component: &str, directory: bool) -> io::Result<()>;
    fn rename_at(
        &self,
        old_dir: &Self::Dir,
        old_component: &str,
        new_dir: &Self::Dir,
        new_component: &str,
    ) -> io::Result<()>;
    fn read_dir(&self, dir: &Self::Dir) -> io::Result<Vec<String>>;
    fn sleep(&self, duration: Duration) -> io::Result<()>;
    fn monotonic_time(&self) -> io::Result<Duration>;
    fn wall_time(&self) -> io::Result<SystemTime>;
    fn random(&self, out: &mut [u8]) -> io::Result<()>;
}
