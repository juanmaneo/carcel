use sandbox_types::{OpenOptions, PalSeekFrom, Stat};
use std::{
    io,
    net::SocketAddr,
    time::{Duration, SystemTime},
};

/// Narrow host interface. Path methods accept one component relative to an opaque directory handle.
///
/// A socket value owns its connection and closes it when it is dropped.
pub trait Pal: Send + Sync + 'static {
    type File: Send + Sync + 'static;
    type Dir: Clone + Send + Sync + 'static;
    type Socket: Send + Sync + 'static;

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

    /// Opens a connection to `addr`.
    ///
    /// # Errors
    ///
    /// Returns the host's error when the connection cannot be made, such as
    /// [`io::ErrorKind::ConnectionRefused`].
    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Socket>;

    /// Sends bytes from `buf` on `socket` and returns how many bytes the host accepted. The count
    /// may be less than `buf.len()`, and a count of 0 is returned only when `buf` is empty.
    ///
    /// # Errors
    ///
    /// Returns the host's error when the send fails.
    fn send(&self, socket: &Self::Socket, buf: &[u8]) -> io::Result<usize>;

    /// Receives bytes from `socket` into `buf` and returns how many bytes were written. A return
    /// value of 0 means the peer closed the connection, or `buf` is empty. The count never exceeds
    /// `buf.len()`.
    ///
    /// # Errors
    ///
    /// Returns the host's error when the receive fails.
    fn recv(&self, socket: &Self::Socket, buf: &mut [u8]) -> io::Result<usize>;
}
