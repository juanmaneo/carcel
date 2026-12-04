//! Windows PAL built on `std` path operations and `winapi-util` handle queries.
//!
//! Every directory handle stores the validated component chain below the root. Before each use,
//! every prefix of that chain is checked, and any symbolic link, junction, or other reparse point
//! is refused. Directory handles therefore do not follow a link that replaces a directory after
//! the handle was opened, because the next use re-checks the whole chain.
//!
//! Limitation: the check and the host call are separate path-based system calls. A concurrent
//! process that replaces a checked directory with a link in that window can redirect one
//! operation. The Unix PAL uses descriptor-relative calls and does not have this gap, so this PAL
//! gives a weaker guarantee and must not be treated as race-free.

use sandbox_pal::Pal;
use sandbox_types::{
    NodeKind, ObjectId, OpenOptions, PalSeekFrom, Stat, lock_unpoisoned, validate_component,
};
use std::{
    fmt::Display,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom as StdSeekFrom, Write},
    net::{SocketAddr, TcpStream},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use winapi_util::file::Information;

// Win32 constant values. std does not export these, and winapi-util reports attributes as u64.
const FILE_ATTRIBUTE_DIRECTORY: u64 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u64 = 0x0000_0400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;

/// Windows implementation of the narrow PAL rooted at an existing directory.
///
/// Like the Unix PAL, this is not a process security boundary: it does not restrict code that
/// runs in the same process. It only limits the paths that PAL callers can reach through it.
#[derive(Debug)]
pub struct WindowsPal {
    root: Arc<PathBuf>,
    started: Instant,
}

/// An opaque directory handle owned by [`WindowsPal`].
///
/// The handle records the root and the validated components below it, and re-checks that path on
/// every use. See the module documentation for the race limitation.
#[derive(Clone, Debug)]
pub struct WindowsDir {
    root: Arc<PathBuf>,
    components: Vec<String>,
}

/// An opaque file handle owned by [`WindowsPal`].
#[derive(Debug)]
pub struct WindowsFile(Mutex<File>);

/// An opaque connected socket owned by [`WindowsPal`]. Dropping it closes the connection.
#[derive(Debug)]
pub struct WindowsSocket(TcpStream);

impl WindowsPal {
    /// Opens the directory that acts as this PAL's virtual root.
    ///
    /// The root must be a directory and must not be a reparse point. Its ancestors are trusted
    /// host configuration and are not checked.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` when `root` does not exist, `NotADirectory` when it is not a directory,
    /// and `PermissionDenied` when it is a symbolic link, junction, or other reparse point.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        check_real_directory(&root)?;
        Ok(Self {
            root: Arc::new(root),
            started: Instant::now(),
        })
    }
}

impl WindowsDir {
    fn host_path(&self) -> io::Result<PathBuf> {
        let mut path = self.root.to_path_buf();
        check_real_directory(&path)?;
        for component in &self.components {
            path.push(component);
            check_real_directory(&path)?;
        }
        Ok(path)
    }

    fn child_path(&self, component: &str) -> io::Result<PathBuf> {
        validate_windows_component(component)?;
        let mut path = self.host_path()?;
        path.push(component);
        Ok(path)
    }
}

impl Pal for WindowsPal {
    type File = WindowsFile;
    type Dir = WindowsDir;
    type Socket = WindowsSocket;

    fn root_dir(&self) -> io::Result<Self::Dir> {
        let dir = WindowsDir {
            root: Arc::clone(&self.root),
            components: Vec::new(),
        };
        dir.host_path()?;
        Ok(dir)
    }

    fn open_at(
        &self,
        dir: &Self::Dir,
        component: &str,
        options: OpenOptions,
    ) -> io::Result<Self::File> {
        let path = dir.child_path(component)?;
        // Opening the reparse point itself lets the handle's attributes reveal a link, which is
        // then refused. Following the link would move the access outside the checked chain.
        let file = context(
            fs::OpenOptions::new()
                .read(options.read || !options.write)
                .write(options.write)
                .create(options.create)
                .truncate(options.truncate)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path),
            "open",
            path.display(),
        )?;
        let information = context(
            winapi_util::file::information(&file),
            "stat",
            path.display(),
        )?;
        refuse_reparse_point(information.file_attributes(), &path)?;
        Ok(WindowsFile(Mutex::new(file)))
    }

    fn open_dir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<Self::Dir> {
        let path = dir.child_path(component)?;
        check_real_directory(&path)?;
        let mut components = dir.components.clone();
        components.push(component.to_owned());
        Ok(WindowsDir {
            root: Arc::clone(&dir.root),
            components,
        })
    }

    fn read(&self, file: &Self::File, buf: &mut [u8]) -> io::Result<usize> {
        context(lock_unpoisoned(&file.0).read(buf), "read", "file")
    }

    fn seek(&self, file: &Self::File, position: PalSeekFrom) -> io::Result<u64> {
        let position = match position {
            PalSeekFrom::Start(offset) => StdSeekFrom::Start(offset),
            PalSeekFrom::Current(offset) => StdSeekFrom::Current(offset),
            PalSeekFrom::End(offset) => StdSeekFrom::End(offset),
        };
        context(lock_unpoisoned(&file.0).seek(position), "seek", "file")
    }

    fn write(&self, file: &Self::File, buf: &[u8]) -> io::Result<usize> {
        context(lock_unpoisoned(&file.0).write(buf), "write", "file")
    }

    fn stat(&self, file: &Self::File) -> io::Result<Stat> {
        let information = context(
            winapi_util::file::information(&*lock_unpoisoned(&file.0)),
            "stat",
            "file",
        )?;
        Ok(stat_from_information(&information))
    }

    fn stat_at(&self, dir: &Self::Dir, component: &str, follow: bool) -> io::Result<Stat> {
        let path = dir.child_path(component)?;
        let information = open_information(&path)?;
        // Following a link is refused rather than performed, so `follow` never leaves the chain.
        if follow {
            refuse_reparse_point(information.file_attributes(), &path)?;
        }
        Ok(stat_from_information(&information))
    }

    fn mkdir_at(&self, dir: &Self::Dir, component: &str) -> io::Result<()> {
        let path = dir.child_path(component)?;
        context(fs::create_dir(&path), "create directory", path.display())
    }

    fn unlink_at(&self, dir: &Self::Dir, component: &str, directory: bool) -> io::Result<()> {
        let path = dir.child_path(component)?;
        let metadata = context(fs::symlink_metadata(&path), "inspect", path.display())?;
        refuse_reparse_point(u64::from(metadata.file_attributes()), &path)?;
        if directory {
            context(fs::remove_dir(&path), "remove directory", path.display())
        } else {
            context(fs::remove_file(&path), "remove file", path.display())
        }
    }

    fn rename_at(
        &self,
        old_dir: &Self::Dir,
        old_component: &str,
        new_dir: &Self::Dir,
        new_component: &str,
    ) -> io::Result<()> {
        let old_path = old_dir.child_path(old_component)?;
        let new_path = new_dir.child_path(new_component)?;
        let metadata = context(
            fs::symlink_metadata(&old_path),
            "inspect",
            old_path.display(),
        )?;
        refuse_reparse_point(u64::from(metadata.file_attributes()), &old_path)?;
        // A replacing rename would overwrite a link at the destination, so refuse that case too.
        reject_existing_reparse_point(&new_path)?;
        context(
            fs::rename(&old_path, &new_path),
            "rename",
            old_path.display(),
        )
    }

    fn read_dir(&self, dir: &Self::Dir) -> io::Result<Vec<String>> {
        let path = dir.host_path()?;
        context(fs::read_dir(&path), "read directory", path.display())?
            .map(|entry| entry_name(entry, &path))
            .collect()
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
        // std has no entropy API on Windows; getrandom wraps the system's ProcessPrng.
        getrandom::fill(out).map_err(io::Error::other)
    }

    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Socket> {
        context(TcpStream::connect(addr), "connect to", addr).map(WindowsSocket)
    }

    fn send(&self, socket: &Self::Socket, buf: &[u8]) -> io::Result<usize> {
        context((&socket.0).write(buf), "send", "socket")
    }

    fn recv(&self, socket: &Self::Socket, buf: &mut [u8]) -> io::Result<usize> {
        context((&socket.0).read(buf), "receive", "socket")
    }
}

fn context<T>(result: io::Result<T>, action: &str, subject: impl Display) -> io::Result<T> {
    result.map_err(|err| io::Error::new(err.kind(), format!("{action} {subject}: {err}")))
}

fn refuse_reparse_point(attributes: u64, path: &Path) -> io::Result<()> {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is a symbolic link or reparse point and is refused",
                path.display()
            ),
        ))
    }
}

fn check_real_directory(path: &Path) -> io::Result<()> {
    let metadata = context(fs::symlink_metadata(path), "inspect", path.display())?;
    refuse_reparse_point(u64::from(metadata.file_attributes()), path)?;
    if metadata.is_dir() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", path.display()),
        ))
    }
}

fn reject_existing_reparse_point(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => {
            let metadata = context(result, "inspect", path.display())?;
            refuse_reparse_point(u64::from(metadata.file_attributes()), path)
        }
    }
}

fn open_information(path: &Path) -> io::Result<Information> {
    // Opening with only FILE_READ_ATTRIBUTES needs no data access. The reparse flag makes the
    // handle refer to a link itself rather than its target, so a link can be detected and refused.
    let handle = context(
        fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path),
        "open",
        path.display(),
    )?;
    context(
        winapi_util::file::information(&handle),
        "stat",
        path.display(),
    )
}

fn stat_from_information(information: &Information) -> Stat {
    let kind = if information.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        NodeKind::Symlink
    } else if information.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
        NodeKind::Directory
    } else {
        NodeKind::File
    };
    Stat {
        object_id: ObjectId(
            (u128::from(information.volume_serial_number()) << 64)
                | u128::from(information.file_index()),
        ),
        kind,
        size: information.file_size(),
    }
}

fn entry_name(result: io::Result<fs::DirEntry>, dir: &Path) -> io::Result<String> {
    let entry = context(result, "read entry in", dir.display())?;
    entry.file_name().into_string().map_err(|name| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "non-UTF-8 name {name:?} in {} is not representable",
                dir.display()
            ),
        )
    })
}

const RESERVED_DEVICE_NAMES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// Rejects components that `validate_component` accepts but Windows cannot address safely.
///
/// Drive prefixes, alternate data streams, reserved device names, and trailing dots or spaces
/// would let a single component name something other than an entry in its parent directory.
fn validate_windows_component(component: &str) -> io::Result<()> {
    validate_component(component)?;
    if component
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        || component.ends_with(['.', ' '])
        || is_reserved_device_name(component)
    {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("PAL operation requires a Windows-safe path component: {component:?}"),
        ))
    } else {
        Ok(())
    }
}

fn is_reserved_device_name(component: &str) -> bool {
    let stem = component
        .split_once('.')
        .map_or(component, |(stem, _)| stem);
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    RESERVED_DEVICE_NAMES.contains(&upper.as_str())
        || is_numbered_device(&upper, "COM")
        || is_numbered_device(&upper, "LPT")
}

/// Matches `COM0`-`COM9` and `LPT0`-`LPT9`, including the superscript digits Windows also reserves.
fn is_numbered_device(name: &str, prefix: &str) -> bool {
    let Some(suffix) = name.strip_prefix(prefix) else {
        return false;
    };
    let mut digits = suffix.chars();
    matches!(
        (digits.next(), digits.next()),
        (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}
