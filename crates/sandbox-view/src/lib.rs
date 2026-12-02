use sandbox_jail::HandlePermit;
use sandbox_jail::{Limits, Quota};
use sandbox_pal::Pal;
use sandbox_perm::check;
use sandbox_types::{
    Access, Credentials, Metadata, ObjectId, OpenOptions, Stat, VirtualPath, lock_unpoisoned,
};
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    sync::{Arc, Mutex},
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

#[derive(Clone, Debug)]
enum ViewDirective {
    Bind {
        source: VirtualPath,
        target: VirtualPath,
        read_only: bool,
    },
    Hide(VirtualPath),
    ReadOnly(VirtualPath),
}

impl ViewConfig {
    /// Parses the supported filesystem-only subset of Bubblewrap options.
    ///
    /// Supported options are `--bind`, `--ro-bind`, `--hide`, and `--ro`.
    /// Bind sources are interpreted beneath the PAL root. All other options,
    /// including process and namespace options, are rejected.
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
                    let source = VirtualPath::parse(source)?;
                    let target = VirtualPath::parse(target)?;
                    config.directives.push(ViewDirective::Bind {
                        source,
                        target,
                        read_only: option == "--ro-bind",
                    });
                }
                "--hide" | "--ro" => {
                    let path = args
                        .get(index)
                        .ok_or_else(|| config_error("missing path argument"))?;
                    index += 1;
                    let path = VirtualPath::parse(path)?;
                    config.directives.push(if option == "--hide" {
                        ViewDirective::Hide(path)
                    } else {
                        ViewDirective::ReadOnly(path)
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

    pub fn bind(&mut self, source: VirtualPath, target: VirtualPath) -> &mut Self {
        self.directives.push(ViewDirective::Bind {
            source,
            target,
            read_only: false,
        });
        self
    }

    pub fn read_only_bind(&mut self, source: VirtualPath, target: VirtualPath) -> &mut Self {
        self.directives.push(ViewDirective::Bind {
            source,
            target,
            read_only: true,
        });
        self
    }

    pub fn hide(&mut self, path: VirtualPath) -> &mut Self {
        self.directives.push(ViewDirective::Hide(path));
        self
    }

    pub fn read_only(&mut self, path: VirtualPath) -> &mut Self {
        self.directives.push(ViewDirective::ReadOnly(path));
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

pub struct Sandbox<P: Pal> {
    pal: P,
    // Handles retain this allocation so identity cannot be reused after the owner drops.
    identity: Arc<()>,
    root: Mount<P::Dir>,
    mounts: HashMap<VirtualPath, Mount<P::Dir>>,
    hidden: HashSet<VirtualPath>,
    read_only: HashSet<VirtualPath>,
    metadata: HashMap<VirtualPath, Metadata>,
    object_metadata: Mutex<HashMap<ObjectId, Metadata>>,
    credentials: Credentials,
    limits: Limits,
    quota: Quota,
}

impl<P: Pal> Sandbox<P> {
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
        })
    }

    /// Constructs a sandbox and applies view directives using only PAL handles.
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
                    source,
                    target,
                    read_only,
                } => {
                    let mut dir = sandbox.root.dir.clone();
                    for component in source.components() {
                        dir = sandbox.pal.open_dir_at(&dir, component)?;
                    }
                    sandbox.bind(target, dir, read_only);
                }
                ViewDirective::Hide(path) => sandbox.hide(path),
                ViewDirective::ReadOnly(path) => sandbox.set_read_only(path),
            }
        }
        Ok(sandbox)
    }

    pub fn bind(&mut self, path: VirtualPath, dir: P::Dir, read_only: bool) {
        self.mounts.insert(path, Mount { dir, read_only });
    }
    pub fn hide(&mut self, path: VirtualPath) {
        self.hidden.insert(path);
    }
    pub fn set_read_only(&mut self, path: VirtualPath) {
        self.read_only.insert(path);
    }
    pub fn set_metadata(&mut self, path: VirtualPath, metadata: Metadata) {
        self.metadata.insert(path, metadata);
    }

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
        let metadata = self.lookup(path)?.clone();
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
            ..metadata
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
    /// accounting or any PAL call. Access, quota, and PAL failures are propagated.
    pub fn write(&self, file: &SandboxFile<P::File>, buf: &[u8]) -> io::Result<usize> {
        if !Arc::ptr_eq(&self.identity, &file.identity) {
            return Err(denied());
        }
        self.quota.check_operation(&self.limits)?;
        if !file.writable {
            return Err(denied());
        }
        let current = *lock_unpoisoned(&file.size);
        Quota::check_file_size(current.saturating_add(buf.len() as u64), &self.limits)?;
        self.quota.charge_written(buf.len() as u64, &self.limits)?;
        let written = self.pal.write(&file.inner, buf)?;
        *lock_unpoisoned(&file.size) = current.saturating_add(written as u64);
        Ok(written)
    }

    fn lookup(&self, path: &VirtualPath) -> io::Result<&Metadata> {
        if self.hidden.iter().any(|hidden| path.starts_with(hidden)) {
            return Err(denied());
        }
        self.metadata.get(path).ok_or_else(denied)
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
    fn check_path_write(&self, path: &VirtualPath) -> io::Result<()> {
        if self.hidden.iter().any(|hidden| path.starts_with(hidden)) {
            return Err(denied());
        }
        if self.read_only.iter().any(|ro| path.starts_with(ro)) {
            return Err(denied());
        }
        if self
            .mounts
            .iter()
            .any(|(mount_path, mount)| mount.read_only && path.starts_with(mount_path))
        {
            return Err(denied());
        }
        Ok(())
    }
    /// Returns the innermost mount covering `path` and its depth in components.
    /// The virtual root is the fallback, so every path has a mount.
    fn mount_for(&self, path: &VirtualPath) -> (usize, &Mount<P::Dir>) {
        self.mounts
            .iter()
            .filter(|(mount_path, _)| path.starts_with(mount_path))
            .max_by_key(|(mount_path, _)| mount_path.components().len())
            .map_or((0, &self.root), |(mount_path, mount)| {
                (mount_path.components().len(), mount)
            })
    }
    /// Callers must have passed `lookup` for `path`, which rejects hidden paths.
    fn resolve_parent<'a>(&self, path: &'a VirtualPath) -> io::Result<(P::Dir, &'a str)> {
        let (name, parents) = path.components().split_last().ok_or_else(denied)?;
        let (depth, mount) = self.mount_for(path);
        if depth == path.components().len() {
            return Err(not_found());
        }
        let mut dir = mount.dir.clone();
        for component in parents.iter().skip(depth) {
            dir = self.pal.open_dir_at(&dir, component)?;
        }
        Ok((dir, name.as_str()))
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
