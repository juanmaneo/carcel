use sandbox_jail::{
    ClockPolicy, HandlePermit, Hostname, HostnamePolicy, Limits, NetworkPolicy, Quota, QuotaError,
    SleepPolicy, SocketPermit,
};
use sandbox_pal::Pal;
use sandbox_perm::check;
use sandbox_types::{
    Access, Credentials, Metadata, NodeKind, ObjectId, OpenOptions, Stat, VirtualPath,
    lock_unpoisoned,
};
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

#[derive(Clone)]
struct Mount<D> {
    dir: D,
    read_only: bool,
}

/// A Bubblewrap-inspired set of portable filesystem-view directives.
///
/// Bind sources are resolved relative to the PAL's trusted root handle; they are
/// not host paths. This configuration does not create namespaces or launch a guest.
#[derive(Clone, Debug, Default)]
pub struct ViewConfig {
    directives: Vec<ViewDirective>,
}

// Paths stay as raw text until `Sandbox::with_config`, so builders and bwrap
// options share one validation point and builders never need a fallible call.
#[derive(Clone, Debug)]
enum ViewDirective {
    Bind {
        source: String,
        target: String,
        read_only: bool,
    },
    Hide(String),
    ReadOnly(String),
}

impl ViewConfig {
    /// Parses the supported filesystem-only subset of Bubblewrap options.
    ///
    /// Supported options are `--bind`, `--ro-bind`, `--hide`, and `--ro`.
    /// Bind sources are interpreted beneath the PAL root. All other options,
    /// including process and namespace options, are rejected.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] when an option is missing its argument or a path
    /// is invalid, and [`io::ErrorKind::Unsupported`] for any option outside the supported subset.
    pub fn parse_bwrap_args(args: &[String]) -> io::Result<Self> {
        let mut config = Self::default();
        let mut index = 0;
        while index < args.len() {
            let option = args[index].as_str();
            index += 1;
            match option {
                "--bind" | "--ro-bind" => {
                    let source = args
                        .get(index)
                        .ok_or_else(|| config_error("missing bind source"))?;
                    let target = args
                        .get(index + 1)
                        .ok_or_else(|| config_error("missing bind target"))?;
                    index += 2;
                    VirtualPath::parse(source)?;
                    VirtualPath::parse(target)?;
                    config.directives.push(ViewDirective::Bind {
                        source: source.to_owned(),
                        target: target.to_owned(),
                        read_only: option == "--ro-bind",
                    });
                }
                "--hide" | "--ro" => {
                    let path = args
                        .get(index)
                        .ok_or_else(|| config_error("missing path argument"))?;
                    index += 1;
                    VirtualPath::parse(path)?;
                    config.directives.push(if option == "--hide" {
                        ViewDirective::Hide(path.to_owned())
                    } else {
                        ViewDirective::ReadOnly(path.to_owned())
                    });
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("unsupported Bubblewrap option: {other}"),
                    ));
                }
            }
        }
        Ok(config)
    }

    /// Adds a writable bind of `source` (beneath the PAL root) at `target`.
    /// Paths are validated by [`Sandbox::with_config`].
    pub fn bind(&mut self, source: &str, target: &str) -> &mut Self {
        self.directives.push(ViewDirective::Bind {
            source: source.to_owned(),
            target: target.to_owned(),
            read_only: false,
        });
        self
    }

    /// Adds a read-only bind of `source` (beneath the PAL root) at `target`.
    /// Paths are validated by [`Sandbox::with_config`].
    pub fn read_only_bind(&mut self, source: &str, target: &str) -> &mut Self {
        self.directives.push(ViewDirective::Bind {
            source: source.to_owned(),
            target: target.to_owned(),
            read_only: true,
        });
        self
    }

    /// Adds a hidden virtual path. Paths are validated by [`Sandbox::with_config`].
    pub fn hide(&mut self, path: &str) -> &mut Self {
        self.directives.push(ViewDirective::Hide(path.to_owned()));
        self
    }

    /// Adds a read-only virtual path. Paths are validated by [`Sandbox::with_config`].
    pub fn read_only(&mut self, path: &str) -> &mut Self {
        self.directives
            .push(ViewDirective::ReadOnly(path.to_owned()));
        self
    }
}

fn config_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// A file capability usable only through the sandbox that opened it.
/// Moving the owning sandbox preserves access; dropping it does not transfer access.
pub struct SandboxFile<F> {
    inner: F,
    identity: Arc<()>,
    readable: bool,
    writable: bool,
    size: Mutex<u64>,
    _permit: HandlePermit,
}

impl<F> fmt::Debug for SandboxFile<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxFile").finish_non_exhaustive()
    }
}

/// A connection capability usable only through the sandbox that connected it.
/// Dropping it closes the connection and releases its socket slot.
pub struct SandboxSocket<S> {
    // Declared before `_permit` so the connection closes before its slot is released.
    inner: S,
    identity: Arc<()>,
    _permit: SocketPermit,
}

impl<S> fmt::Debug for SandboxSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxSocket").finish_non_exhaustive()
    }
}

/// Why [`Sandbox::chroot`] refused to re-root the view. The view is unchanged on error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChrootError {
    /// The target is hidden, has no metadata, or fails the search or execute check.
    #[error("chroot target is denied by sandbox policy")]
    Denied(#[source] io::Error),
    /// The target exists but is not a directory.
    #[error("chroot target is not a directory")]
    NotDirectory,
    /// The operation quota is spent.
    #[error("chroot exceeded the operation quota")]
    Quota(#[from] QuotaError),
    /// The PAL could not open the target directory.
    #[error("failed to open chroot target directory")]
    Pal(#[source] io::Error),
}

/// A policy-enforcing view of the filesystem exposed by a PAL.
///
/// Every handle and path goes through the PAL handles held by the view and is checked against
/// its policy, quotas, and credentials.
pub struct Sandbox<P: Pal> {
    pal: P,
    // Handles retain this allocation so identity cannot be reused after the owner drops.
    identity: Arc<()>,
    root: Mount<P::Dir>,
    // Keys are component lists rather than `VirtualPath` so that re-rooting can rebase them.
    mounts: HashMap<Vec<String>, Mount<P::Dir>>,
    hidden: HashSet<Vec<String>>,
    read_only: HashSet<Vec<String>>,
    metadata: HashMap<Vec<String>, Metadata>,
    object_metadata: Mutex<HashMap<ObjectId, Metadata>>,
    credentials: Credentials,
    limits: Limits,
    quota: Quota,
    network: NetworkPolicy,
    sleep_policy: SleepPolicy,
    clock: ClockPolicy,
    hostname: HostnamePolicy,
}

impl<P: Pal> Sandbox<P> {
    /// Creates a view rooted at the PAL root directory. The empty policy denies every path until
    /// the view is configured.
    ///
    /// # Errors
    /// Returns the PAL's error when it cannot open its root directory.
    pub fn new(pal: P, credentials: Credentials, limits: Limits) -> io::Result<Self> {
        let root = Mount {
            dir: pal.root_dir()?,
            read_only: false,
        };
        Ok(Self {
            pal,
            identity: Arc::new(()),
            root,
            mounts: HashMap::new(),
            hidden: HashSet::new(),
            read_only: HashSet::new(),
            metadata: HashMap::new(),
            object_metadata: Mutex::new(HashMap::new()),
            credentials,
            limits,
            quota: Quota::default(),
            // Fail closed: a sandbox without explicit policy has no network and no sleeps.
            network: NetworkPolicy::default(),
            sleep_policy: SleepPolicy::new(Duration::ZERO),
            clock: ClockPolicy::default(),
            hostname: HostnamePolicy::default(),
        })
    }

    /// Replaces the network allowlist. The default denies every connection.
    #[must_use]
    pub fn with_network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    /// Replaces the sleep limit. The default permits only zero-length sleeps.
    #[must_use]
    pub fn with_sleep(mut self, sleep: SleepPolicy) -> Self {
        self.sleep_policy = sleep;
        self
    }

    /// Replaces the wall-clock policy. The default exposes host wall time.
    #[must_use]
    pub fn with_clock(mut self, clock: ClockPolicy) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the hostname exposed through [`Sandbox::hostname`]. The default is `sandbox`.
    #[must_use]
    pub fn with_hostname(mut self, hostname: HostnamePolicy) -> Self {
        self.hostname = hostname;
        self
    }

    /// Returns the guest-visible hostname and charges one operation.
    ///
    /// # Errors
    /// Returns the operation quota error when the operation budget is spent.
    pub fn hostname(&self) -> io::Result<&Hostname> {
        self.quota.check_operation(&self.limits)?;
        Ok(self.hostname.hostname())
    }

    /// Returns wall-clock time after applying the configured clock policy.
    ///
    /// # Errors
    /// Returns the operation quota error when the operation budget is spent, or propagates a PAL
    /// error when host wall time cannot be read.
    pub fn wall_time(&self) -> io::Result<SystemTime> {
        self.quota.check_operation(&self.limits)?;
        let host_now = self.pal.wall_time()?;
        Ok(self.clock.wall_time(host_now))
    }

    /// Returns host-driven monotonic time and charges one operation. Monotonic time is not frozen
    /// by the wall-clock policy so guest timeouts and progress continue to work.
    ///
    /// # Errors
    /// Returns the operation quota error when the operation budget is spent, or propagates a PAL
    /// error when monotonic time cannot be read.
    pub fn monotonic_time(&self) -> io::Result<Duration> {
        self.quota.check_operation(&self.limits)?;
        self.pal.monotonic_time()
    }

    /// Opens a connection to `addr` when the network policy allows it. The connection holds one
    /// socket slot until the returned [`SandboxSocket`] is dropped.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::PermissionDenied`] when `addr` is not allowlisted, before the
    /// socket quota is checked or the PAL is called. The operation quota and socket quota errors
    /// are returned when their budgets are spent. A PAL connect failure is propagated and releases
    /// the socket slot it reserved.
    pub fn connect(&self, addr: SocketAddr) -> io::Result<SandboxSocket<P::Socket>> {
        self.quota.check_operation(&self.limits)?;
        self.network.check_connect(addr).map_err(io::Error::from)?;
        let permit = self.quota.acquire_socket(&self.limits)?;
        let inner = self.pal.connect(addr)?;
        Ok(SandboxSocket {
            inner,
            identity: Arc::clone(&self.identity),
            _permit: permit,
        })
    }

    /// Sends bytes on a socket connected by this sandbox. Returns how many bytes the PAL accepted.
    ///
    /// # Errors
    /// Foreign sockets return [`io::ErrorKind::PermissionDenied`] before quota accounting or any
    /// PAL call. Operation quota and PAL failures are propagated. A PAL that reports more bytes
    /// than `buf` holds returns [`io::ErrorKind::InvalidData`].
    pub fn send(&self, socket: &SandboxSocket<P::Socket>, buf: &[u8]) -> io::Result<usize> {
        if !Arc::ptr_eq(&self.identity, &socket.identity) {
            return Err(denied());
        }
        self.quota.check_operation(&self.limits)?;
        let sent = self.pal.send(&socket.inner, buf)?;
        checked_count(sent, buf.len())
    }

    /// Receives bytes from a socket connected by this sandbox into `buf`. Returns how many bytes
    /// were written, where 0 means the peer closed the connection.
    ///
    /// # Errors
    /// Foreign sockets return [`io::ErrorKind::PermissionDenied`] before quota accounting or any
    /// PAL call. Operation quota and PAL failures are propagated. A PAL that reports more bytes
    /// than `buf` holds returns [`io::ErrorKind::InvalidData`].
    pub fn recv(&self, socket: &SandboxSocket<P::Socket>, buf: &mut [u8]) -> io::Result<usize> {
        if !Arc::ptr_eq(&self.identity, &socket.identity) {
            return Err(denied());
        }
        self.quota.check_operation(&self.limits)?;
        let received = self.pal.recv(&socket.inner, buf)?;
        checked_count(received, buf.len())
    }

    /// Sleeps for `duration` through the PAL when the sleep policy permits it.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::PermissionDenied`] when `duration` exceeds the sleep limit, so the
    /// PAL is never called. Operation quota and PAL failures are propagated.
    pub fn sleep(&self, duration: Duration) -> io::Result<()> {
        self.quota.check_operation(&self.limits)?;
        self.sleep_policy.check_sleep(duration)?;
        self.pal.sleep(duration)
    }

    /// Constructs a sandbox and applies view directives using only PAL handles.
    ///
    /// # Errors
    /// Returns the error from [`Sandbox::new`] when the root cannot be opened. A bind source that
    /// the PAL cannot open is propagated, and an invalid directive path returns
    /// [`io::ErrorKind::InvalidInput`].
    pub fn with_config(
        pal: P,
        credentials: Credentials,
        limits: Limits,
        config: ViewConfig,
    ) -> io::Result<Self> {
        let mut sandbox = Self::new(pal, credentials, limits)?;
        for directive in config.directives {
            match directive {
                ViewDirective::Bind {
                    source: source_text,
                    target: target_text,
                    read_only,
                } => {
                    let source = VirtualPath::parse(&source_text)?;
                    let target = VirtualPath::parse(&target_text)?;
                    let mut dir = sandbox.root.dir.clone();
                    for component in source.components() {
                        dir = sandbox.pal.open_dir_at(&dir, component)?;
                    }
                    sandbox.bind(target, dir, read_only);
                }
                ViewDirective::Hide(path) => sandbox.hide(VirtualPath::parse(&path)?),
                ViewDirective::ReadOnly(path) => sandbox.set_read_only(VirtualPath::parse(&path)?),
            }
        }
        Ok(sandbox)
    }

    /// Mounts `dir` at `path`. Paths beneath `path` resolve through `dir`, and a `read_only`
    /// mount rejects writes beneath it.
    pub fn bind(&mut self, path: VirtualPath, dir: P::Dir, read_only: bool) {
        self.mounts
            .insert(path.components().to_vec(), Mount { dir, read_only });
    }

    /// Hides `path` and everything beneath it. Access to hidden paths is denied.
    pub fn hide(&mut self, path: VirtualPath) {
        self.hidden.insert(path.components().to_vec());
    }

    /// Marks `path` and everything beneath it read-only.
    pub fn set_read_only(&mut self, path: VirtualPath) {
        self.read_only.insert(path.components().to_vec());
    }

    /// Records the policy metadata for `path`. A path without metadata is denied.
    pub fn set_metadata(&mut self, path: VirtualPath, metadata: Metadata) {
        self.metadata.insert(path.components().to_vec(), metadata);
    }

    /// Re-roots this view at the directory `path`, the portable analogue of `chroot(2)`.
    /// No host syscall is made. Paths outside `path` become unreachable. Mounts, hidden
    /// entries, read-only entries, and metadata beneath `path` move with it. Handles opened
    /// before the call stay usable.
    ///
    /// The target and every ancestor must grant search and execute access, so the view cannot
    /// re-root into a directory it could not otherwise reach. Unlike `chroot(2)`, no root
    /// privilege is needed. Each call consumes one operation from the quota.
    ///
    /// # Errors
    /// Returns [`ChrootError::Quota`] when the operation budget is spent,
    /// [`ChrootError::Denied`] when the target is hidden, lacks metadata, or fails the search or
    /// execute check, [`ChrootError::NotDirectory`] when the target is not a directory, and
    /// [`ChrootError::Pal`] when the PAL cannot open the target. The view is unchanged on error.
    pub fn chroot(&mut self, path: &VirtualPath) -> Result<(), ChrootError> {
        self.quota.check_operation(&self.limits)?;
        let kind = self.lookup(path).map_err(ChrootError::Denied)?.kind;
        self.authorize_parent_search(path)
            .map_err(ChrootError::Denied)?;
        self.authorize(path, Access::Execute)
            .map_err(ChrootError::Denied)?;
        if kind != NodeKind::Directory {
            return Err(ChrootError::NotDirectory);
        }
        let components = path.components();
        // Every fallible step runs before any field changes, so an error leaves the view intact.
        let dir = self.open_dir(components).map_err(ChrootError::Pal)?;
        let mut read_only: HashSet<Vec<String>> = self
            .read_only
            .iter()
            .filter_map(|entry| rebase(entry, components))
            .collect();
        // A read-only ancestor or read-only mount covering the target makes the new root read-only.
        if self.is_read_only(components) {
            read_only.insert(Vec::new());
        }
        let hidden: HashSet<Vec<String>> = self
            .hidden
            .iter()
            .filter_map(|entry| rebase(entry, components))
            .collect();
        let metadata: HashMap<Vec<String>, Metadata> = self
            .metadata
            .iter()
            .filter_map(|(key, value)| {
                rebase(key, components).map(|rebased| (rebased, value.clone()))
            })
            .collect();
        // A mount exactly at the target becomes the new root, so it is not kept as a child mount.
        let mounts: HashMap<Vec<String>, Mount<P::Dir>> = self
            .mounts
            .iter()
            .filter_map(|(key, mount)| {
                rebase(key, components)
                    .filter(|rebased| !rebased.is_empty())
                    .map(|rebased| (rebased, mount.clone()))
            })
            .collect();
        self.root = Mount {
            dir,
            read_only: false,
        };
        self.mounts = mounts;
        self.hidden = hidden;
        self.read_only = read_only;
        self.metadata = metadata;
        Ok(())
    }

    /// Returns the metadata recorded by the most recent successful [`Sandbox::open`] of
    /// `object_id`, or `None` when no such object has been opened through this view.
    pub fn metadata_for_object(&self, object_id: ObjectId) -> Option<Metadata> {
        lock_unpoisoned(&self.object_metadata)
            .get(&object_id)
            .cloned()
    }

    /// Opens an authorized path with at least one of read or write enabled.
    /// Creation and truncation additionally require write access.
    ///
    /// # Errors
    /// Invalid options return [`io::ErrorKind::InvalidInput`] before any PAL call.
    /// Policy, quota, and PAL failures are propagated as I/O errors.
    pub fn open(
        &self,
        path: &VirtualPath,
        options: OpenOptions,
    ) -> io::Result<SandboxFile<P::File>> {
        if !options.read && !options.write {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "open requires read or write access",
            ));
        }
        if (options.create || options.truncate) && !options.write {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "create and truncate require write access",
            ));
        }
        self.quota.check_operation(&self.limits)?;
        if options.write {
            self.check_path_write(path)?;
        }
        let looked_up = self.lookup(path)?.clone();
        if options.read {
            self.authorize(path, Access::Read)?;
        }
        if options.write {
            self.authorize(path, Access::Write)?;
        }
        self.authorize_parent_search(path)?;
        let (parent, name) = self.resolve_parent(path)?;
        let permit = self.quota.acquire_handle(&self.limits)?;
        let file = self.pal.open_at(&parent, name, options)?;
        let stat = self.pal.stat(&file)?;
        Quota::check_file_size(stat.size, &self.limits)?;
        let metadata = Metadata {
            object_id: stat.object_id,
            ..looked_up
        };
        lock_unpoisoned(&self.object_metadata).insert(stat.object_id, metadata);
        Ok(SandboxFile {
            inner: file,
            identity: Arc::clone(&self.identity),
            readable: options.read,
            writable: options.write,
            size: Mutex::new(stat.size),
            _permit: permit,
        })
    }

    /// Reads a file opened by this sandbox.
    ///
    /// # Errors
    /// Foreign handles return [`io::ErrorKind::PermissionDenied`] before quota
    /// accounting or any PAL call. Access, quota, and PAL failures are propagated.
    pub fn read(&self, file: &SandboxFile<P::File>, buf: &mut [u8]) -> io::Result<usize> {
        if !Arc::ptr_eq(&self.identity, &file.identity) {
            return Err(denied());
        }
        self.quota.check_operation(&self.limits)?;
        if !file.readable {
            return Err(denied());
        }
        self.pal.read(&file.inner, buf)
    }

    /// Writes a file opened by this sandbox.
    ///
    /// # Errors
    /// Foreign handles return [`io::ErrorKind::PermissionDenied`] before quota
    /// accounting or any PAL call. A write that does not fit the remaining byte budget returns
    /// [`io::ErrorKind::StorageFull`] before any PAL call. Access, quota, and PAL failures are
    /// propagated and leave the file size and byte budget unchanged. A PAL that reports more
    /// bytes than `buf` holds returns [`io::ErrorKind::InvalidData`] with the same effect.
    pub fn write(&self, file: &SandboxFile<P::File>, buf: &[u8]) -> io::Result<usize> {
        if !Arc::ptr_eq(&self.identity, &file.identity) {
            return Err(denied());
        }
        self.quota.check_operation(&self.limits)?;
        if !file.writable {
            return Err(denied());
        }
        let requested = byte_count(buf.len());
        let current = *lock_unpoisoned(&file.size);
        Quota::check_file_size(current.saturating_add(requested), &self.limits)?;
        // Held across the PAL call so that concurrent writes cannot both pass the budget check.
        let reservation = self.quota.reserve_write(requested, &self.limits)?;
        let written = self.pal.write(&file.inner, buf)?;
        let written_bytes = byte_count(written);
        // Rejects a PAL that claims more bytes than `buf` holds before the size or budget changes,
        // so callers can rely on `written <= buf.len()`.
        reservation.commit(written_bytes)?;
        *lock_unpoisoned(&file.size) = current.saturating_add(written_bytes);
        Ok(written)
    }

    /// Writes all of `buf` to a file opened by this sandbox, retrying short writes.
    ///
    /// # Errors
    /// Errors from [`Sandbox::write`] are propagated. A PAL that accepts zero bytes
    /// returns [`io::ErrorKind::WriteZero`] instead of looping forever. A PAL that reports more
    /// bytes than remain returns [`io::ErrorKind::InvalidData`] instead of advancing past the end.
    pub fn write_all(&self, file: &SandboxFile<P::File>, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let written = self.write(file, buf)?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "PAL accepted zero bytes for a non-empty write",
                ));
            }
            // `write` rejects counts above `buf.len()`, so this slice stays in bounds.
            buf = &buf[written..];
        }
        Ok(())
    }

    fn lookup(&self, path: &VirtualPath) -> io::Result<&Metadata> {
        let components = path.components();
        if self.is_hidden(components) {
            return Err(denied());
        }
        self.metadata.get(components).ok_or_else(denied)
    }
    fn authorize(&self, path: &VirtualPath, access: Access) -> io::Result<()> {
        check(self.lookup(path)?, self.credentials, access)
    }
    fn authorize_parent_search(&self, path: &VirtualPath) -> io::Result<()> {
        for parent in std::iter::successors(path.parent(), VirtualPath::parent)
            .take_while(|parent| !parent.is_root())
        {
            self.authorize(&parent, Access::Execute)?;
        }
        Ok(())
    }
    fn is_hidden(&self, components: &[String]) -> bool {
        self.hidden
            .iter()
            .any(|hidden| components.starts_with(hidden))
    }
    /// A path is read-only when it lies beneath a read-only entry or a read-only mount.
    fn is_read_only(&self, components: &[String]) -> bool {
        self.read_only.iter().any(|ro| components.starts_with(ro))
            || self
                .mounts
                .iter()
                .any(|(mount_path, mount)| mount.read_only && components.starts_with(mount_path))
    }
    fn check_path_write(&self, path: &VirtualPath) -> io::Result<()> {
        let components = path.components();
        if self.is_hidden(components) || self.is_read_only(components) {
            return Err(denied());
        }
        Ok(())
    }
    /// Returns the innermost mount covering `components` and its depth in components.
    /// The virtual root is the fallback, so every path has a mount.
    fn mount_for(&self, components: &[String]) -> (usize, &Mount<P::Dir>) {
        self.mounts
            .iter()
            .filter(|(mount_path, _)| components.starts_with(mount_path))
            .max_by_key(|(mount_path, _)| mount_path.len())
            .map_or((0, &self.root), |(mount_path, mount)| {
                (mount_path.len(), mount)
            })
    }
    /// Opens the directory named by `components`, starting from the innermost mount covering it.
    fn open_dir(&self, components: &[String]) -> io::Result<P::Dir> {
        let (depth, mount) = self.mount_for(components);
        let mut dir = mount.dir.clone();
        for component in components.iter().skip(depth) {
            dir = self.pal.open_dir_at(&dir, component)?;
        }
        Ok(dir)
    }
    /// Callers must have passed `lookup` for `path`, which rejects hidden paths.
    fn resolve_parent<'a>(&self, path: &'a VirtualPath) -> io::Result<(P::Dir, &'a str)> {
        let components = path.components();
        let (name, parents) = components.split_last().ok_or_else(denied)?;
        // A mount point is not an entry of the directory that would contain it, so it cannot be opened by name.
        if self.mount_for(components).0 == components.len() {
            return Err(not_found());
        }
        Ok((self.open_dir(parents)?, name.as_str()))
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "path denied by sandbox policy",
    )
}
fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "path is not mounted")
}

// `usize` is 64 bits on every supported target, so widening a length to `u64` is lossless. The
// assertion makes any other width a build error rather than a runtime error path.
const _: () = assert!(usize::BITS == 64);

/// Widens a buffer length or PAL count to the 64-bit quota arithmetic.
fn byte_count(len: usize) -> u64 {
    len as u64
}

/// Rejects a PAL count above the buffer length, so callers can slice by the returned count.
fn checked_count(count: usize, len: usize) -> io::Result<usize> {
    if count > len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PAL reported more bytes than the buffer holds",
        ));
    }
    Ok(count)
}

/// Expresses `components` relative to `target`, or returns `None` when it lies outside `target`.
fn rebase(components: &[String], target: &[String]) -> Option<Vec<String>> {
    components.strip_prefix(target).map(<[String]>::to_vec)
}

/// Builds the metadata record for an object from its PAL `stat` and the policy fields.
/// The ACL is absent, and the object id and kind come from `stat`.
pub fn metadata_for(
    stat: Stat,
    uid: sandbox_types::VirtualUid,
    gid: sandbox_types::VirtualGid,
    mode: sandbox_types::VirtualMode,
) -> Metadata {
    Metadata {
        object_id: stat.object_id,
        uid,
        gid,
        mode,
        acl: None,
        kind: stat.kind,
    }
}
