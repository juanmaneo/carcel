use sandbox_jail::HandlePermit;
use sandbox_jail::{Limits, Quota};
use sandbox_pal::Pal;
use sandbox_perm::check;
use sandbox_types::{
    Access, Credentials, Metadata, NodeKind, ObjectId, OpenOptions, Stat, VirtualPath,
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
    metadata: Option<Metadata>,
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
        let root = pal.root_dir()?;
        let mut mounts = HashMap::new();
        mounts.insert(
            VirtualPath::root(),
            Mount {
                dir: root,
                read_only: false,
            },
        );
        Ok(Self {
            pal,
            identity: Arc::new(()),
            mounts,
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
                    let mut dir = sandbox.pal.root_dir()?;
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
        self.object_metadata
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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
            self.authorize(path, Access::Write)?;
        }
        if options.read {
            self.authorize(path, Access::Read)?;
        }
        self.authorize_parent_search(path)?;
        let (parent, name) = self.resolve_parent(path)?;
        let permit = self.quota.acquire_handle(&self.limits)?;
        let file = self.pal.open_at(&parent, name, options)?;
        let stat = self.pal.stat(&file)?;
        Quota::check_file_size(stat.size, &self.limits)?;
        let mut metadata = self.metadata.get(path).cloned();
        if let Some(meta) = &mut metadata {
            meta.object_id = stat.object_id;
            self.object_metadata
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(stat.object_id, meta.clone());
        }
        Ok(SandboxFile {
            inner: file,
            identity: Arc::clone(&self.identity),
            metadata,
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
        check(
            file.metadata.as_ref().ok_or_else(denied)?,
            self.credentials,
            Access::Read,
        )?;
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
        check(
            file.metadata.as_ref().ok_or_else(denied)?,
            self.credentials,
            Access::Write,
        )?;
        let current = *file.size.lock().unwrap_or_else(|e| e.into_inner());
        Quota::check_file_size(current.saturating_add(buf.len() as u64), &self.limits)?;
        self.quota.charge_written(buf.len() as u64, &self.limits)?;
        let written = self.pal.write(&file.inner, buf)?;
        *file.size.lock().unwrap_or_else(|e| e.into_inner()) =
            current.saturating_add(written as u64);
        Ok(written)
    }

    fn authorize(&self, path: &VirtualPath, access: Access) -> io::Result<()> {
        if self.hidden.iter().any(|hidden| path.starts_with(hidden)) {
            return Err(denied());
        }
        let meta = self.metadata.get(path).ok_or_else(denied)?;
        check(meta, self.credentials, access)
    }
    fn authorize_parent_search(&self, path: &VirtualPath) -> io::Result<()> {
        for length in 1..path.components().len() {
            let parent = path.prefix(length).ok_or_else(denied)?;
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
    fn resolve_parent<'a>(&self, path: &'a VirtualPath) -> io::Result<(P::Dir, &'a str)> {
        if path.is_root() || self.hidden.iter().any(|hidden| path.starts_with(hidden)) {
            return Err(denied());
        }
        let (mount_path, mount) = self
            .mounts
            .iter()
            .filter(|(p, _)| path.starts_with(p))
            .max_by_key(|(p, _)| p.components().len())
            .ok_or_else(not_found)?;
        let relative = path.strip_prefix(mount_path).ok_or_else(not_found)?;
        let name = relative.last().ok_or_else(not_found)?.as_str();
        let mut dir = mount.dir.clone();
        for component in &relative[..relative.len() - 1] {
            dir = self.pal.open_dir_at(&dir, component)?;
        }
        Ok((dir, name))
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
        kind: match stat.kind {
            NodeKind::File => NodeKind::File,
            NodeKind::Directory => NodeKind::Directory,
            NodeKind::Symlink => NodeKind::Symlink,
            NodeKind::Other => NodeKind::Other,
        },
    }
}
