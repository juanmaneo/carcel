use sandbox_run::{Plan, PlanBuilder, launch};
use std::{
    collections::hash_map::RandomState,
    env,
    ffi::OsString,
    fs,
    hash::{BuildHasher, Hasher},
    io,
    num::NonZeroU64,
    os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

/// Internal subcommand that runs inside the new namespaces. It is not a user-facing command.
pub(crate) const ENTER_SUBCOMMAND: &str = "__enter";

const USAGE: &str = "usage: carcel run [--max-open-files COUNT] [--max-processes COUNT] [--max-cpu-seconds SECONDS] [--max-address-space BYTES] [--max-file-size BYTES] [--cwd DIR] [--env NAME]... [--set-env NAME=VALUE]... [--loopback] [--noexec-writable] [--helper PROGRAM [--helper-arg ARG]...]... [--bind SRC DST | --ro-bind SRC DST | --tmpfs DST BYTES]... -- PROGRAM [ARG]...";

/// `PATH` of every guest. It is fixed, so the host's `PATH` never reaches the guest.
const GUEST_PATH: &str = "/usr/bin:/bin";

/// Exit status reported when a guest ends with neither an exit code nor a signal. Unix always
/// reports one of the two, so this is a fail-closed fallback that is not expected in practice.
const FAILURE_STATUS: i32 = 1;
/// Shell convention for a process killed by a signal: `128 + signal number`.
const SIGNAL_STATUS_BASE: i32 = 128;

/// One mount of the new root. The launcher validates each directive before any namespace exists.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Directive {
    /// A writable bind of the host directory `source` at `target`.
    Bind { source: PathBuf, target: String },
    /// A read-only bind of the host path `source` at `target`.
    ReadOnlyBind { source: PathBuf, target: String },
    /// An empty tmpfs at `target` that holds at most `max_bytes` of file data.
    Tmpfs {
        target: String,
        max_bytes: NonZeroU64,
    },
}

/// A helper program and its arguments, started inside the guest root before the guest command.
#[derive(Debug)]
pub(crate) struct HelperSpec {
    pub(crate) program: PathBuf,
    pub(crate) arguments: Vec<OsString>,
}

/// Everything that describes one guest: the root it sees, its limits, its working directory and
/// environment, and its command line.
#[derive(Debug)]
pub(crate) struct Spec {
    pub(crate) directives: Vec<Directive>,
    pub(crate) max_open_files: Option<NonZeroU64>,
    pub(crate) max_processes: Option<NonZeroU64>,
    /// Per-process limits, each applied with equal soft and hard values.
    pub(crate) resource_limits: ResourceLimits,
    pub(crate) cwd: Option<PathBuf>,
    /// Names of host environment variables copied into the guest when they are set.
    pub(crate) env: Vec<String>,
    /// Environment variables set explicitly on the guest, after passed host variables.
    pub(crate) set_env: Vec<(String, String)>,
    pub(crate) loopback: bool,
    /// Whether writable binds are mounted `noexec`. Tmpfs mounts are always `noexec`.
    pub(crate) noexec_writable: bool,
    pub(crate) helpers: Vec<HelperSpec>,
    pub(crate) guest: OsString,
    pub(crate) guest_arguments: Vec<OsString>,
}

/// CPU-time, address-space, and file-size limits of each guest process. `None` leaves the limit
/// inherited from the host.
#[derive(Debug, Default)]
pub(crate) struct ResourceLimits {
    pub(crate) cpu_seconds: Option<NonZeroU64>,
    pub(crate) address_space: Option<NonZeroU64>,
    pub(crate) file_size: Option<NonZeroU64>,
}

/// The `carcel run` option of each resource limit, shared by the parser and the encoder.
const MAX_CPU_SECONDS: &str = "--max-cpu-seconds";
const MAX_ADDRESS_SPACE: &str = "--max-address-space";
const MAX_FILE_SIZE: &str = "--max-file-size";
const NOEXEC_WRITABLE: &str = "--noexec-writable";

/// A staging directory that is removed when the run finishes.
struct StagingRoot {
    path: PathBuf,
}

/// Starts `PROGRAM` under fresh namespaces built from the directives and returns its status.
///
/// The directives are validated before any namespace exists. The launcher then re-executes
/// carcel inside the namespaces, where the same directives are validated and applied by
/// `enter`. The staging root that receives the mounts is created for this run and removed
/// afterwards.
///
/// # Errors
///
/// Returns an I/O error for malformed arguments, invalid or conflicting directives, a missing
/// `unshare`, a failed staging directory, or an unreadable executable path.
pub(crate) fn run(arguments: impl Iterator<Item = OsString>) -> io::Result<i32> {
    let spec = parse(arguments)?;
    execute(spec, &env::current_exe()?)
}

/// Starts the guest described by `spec` under fresh namespaces. Used by `run` and by `carcel jail`.
/// `self_exe` is the carcel binary that runs the namespace entry step.
///
/// # Errors
///
/// Returns the same errors as [`run`].
pub(crate) fn execute(spec: Spec, self_exe: &Path) -> io::Result<i32> {
    validate_spec(&spec)?;

    let staging = StagingRoot::create()?;
    let mut enter_arguments = vec![OsString::from(ENTER_SUBCOMMAND), staging.path().into()];
    enter_arguments.extend(encode(&spec));
    enter_arguments.push(OsString::from("--"));
    enter_arguments.push(spec.guest);
    enter_arguments.extend(spec.guest_arguments);
    let status = launch(self_exe, &enter_arguments)?;
    Ok(exit_code(&status))
}

/// Runs inside the namespaces: builds the root under the staging directory named by the first
/// argument, pivots into it, runs the guest as a child under the guest policy and returns its
/// exit status. The guest is not exec'd in place so that this process exits normally.
///
/// # Errors
///
/// Returns an I/O error for malformed arguments, invalid directives, a failed mount, pivot, or
/// policy installation, or a guest that cannot be started.
pub(crate) fn enter(mut arguments: impl Iterator<Item = OsString>) -> io::Result<i32> {
    let new_root = PathBuf::from(arguments.next().ok_or_else(usage)?);
    let spec = parse(arguments)?;
    let plan = build_plan(&spec)?;
    let status = sandbox_run::enter(&plan, &new_root, guest_command(&spec))?;
    Ok(exit_code(&status))
}

impl StagingRoot {
    fn create() -> io::Result<Self> {
        // A random suffix keeps a stale directory left by a reused process id from colliding.
        // `RandomState` is seeded from the operating system, so the suffix is not predictable.
        let suffix = RandomState::new().build_hasher().finish();
        let path = env::temp_dir().join(format!("carcel-run-{}-{suffix:016x}", std::process::id()));
        // The mode is set by `mkdir` itself. A later `chmod` would leave a window in which the
        // directory has the umask's default mode and other users can enter it.
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingRoot {
    fn drop(&mut self) {
        // Best-effort cleanup: a failed removal must not replace the guest's exit status.
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn validate_spec(spec: &Spec) -> io::Result<()> {
    build_plan(spec).map(drop)
}

fn build_plan(spec: &Spec) -> io::Result<Plan> {
    let mut builder = PlanBuilder::new();
    if let Some(limit) = spec.max_open_files {
        builder.max_open_files(limit);
    }
    if let Some(limit) = spec.max_processes {
        builder.max_processes(limit);
    }
    let limits = &spec.resource_limits;
    if let Some(seconds) = limits.cpu_seconds {
        builder.max_cpu_seconds(seconds);
    }
    if let Some(bytes) = limits.address_space {
        builder.max_address_space(bytes);
    }
    if let Some(bytes) = limits.file_size {
        builder.max_file_size(bytes);
    }
    for directive in &spec.directives {
        match directive {
            Directive::Bind { source, target } => builder.bind(source, target)?,
            Directive::ReadOnlyBind { source, target } => builder.read_only_bind(source, target)?,
            Directive::Tmpfs { target, max_bytes } => builder.tmpfs(target, *max_bytes)?,
        };
    }
    if spec.loopback {
        builder.loopback();
    }
    if spec.noexec_writable {
        builder.noexec_writable();
    }
    for helper in &spec.helpers {
        builder.helper(&helper.program, helper.arguments.clone())?;
    }
    Ok(builder.build()?)
}

/// The command line that `enter` parses, minus the staging root and the guest command.
fn encode(spec: &Spec) -> Vec<OsString> {
    let mut encoded = Vec::new();
    if let Some(limit) = spec.max_open_files {
        encoded.push(OsString::from("--max-open-files"));
        encoded.push(OsString::from(limit.to_string()));
    }
    if let Some(limit) = spec.max_processes {
        encoded.push(OsString::from("--max-processes"));
        encoded.push(OsString::from(limit.to_string()));
    }
    let limits = &spec.resource_limits;
    for (option, limit) in [
        (MAX_CPU_SECONDS, limits.cpu_seconds),
        (MAX_ADDRESS_SPACE, limits.address_space),
        (MAX_FILE_SIZE, limits.file_size),
    ] {
        if let Some(value) = limit {
            encoded.push(OsString::from(option));
            encoded.push(OsString::from(value.to_string()));
        }
    }
    if let Some(cwd) = &spec.cwd {
        encoded.push(OsString::from("--cwd"));
        encoded.push(OsString::from(cwd));
    }
    for name in &spec.env {
        encoded.push(OsString::from("--env"));
        encoded.push(OsString::from(name));
    }
    for (name, value) in &spec.set_env {
        encoded.push(OsString::from("--set-env"));
        encoded.push(OsString::from(format!("{name}={value}")));
    }
    if spec.loopback {
        encoded.push(OsString::from("--loopback"));
    }
    if spec.noexec_writable {
        encoded.push(OsString::from(NOEXEC_WRITABLE));
    }
    for helper in &spec.helpers {
        encoded.push(OsString::from("--helper"));
        encoded.push(OsString::from(&helper.program));
        for argument in &helper.arguments {
            encoded.push(OsString::from("--helper-arg"));
            encoded.push(argument.clone());
        }
    }
    for directive in &spec.directives {
        encode_directive(directive, &mut encoded);
    }
    encoded
}

fn encode_directive(directive: &Directive, encoded: &mut Vec<OsString>) {
    match directive {
        Directive::Bind { source, target } => {
            encoded.extend([
                OsString::from("--bind"),
                OsString::from(source),
                OsString::from(target),
            ]);
        }
        Directive::ReadOnlyBind { source, target } => {
            encoded.extend([
                OsString::from("--ro-bind"),
                OsString::from(source),
                OsString::from(target),
            ]);
        }
        Directive::Tmpfs { target, max_bytes } => {
            encoded.extend([
                OsString::from("--tmpfs"),
                OsString::from(target),
                OsString::from(max_bytes.to_string()),
            ]);
        }
    }
}

/// The guest's command. Its environment is cleared, then contains passed host variables, explicit
/// `set_env` values, and the fixed `PATH`. It starts in `spec.cwd` when one is set.
fn guest_command(spec: &Spec) -> Command {
    let mut command = Command::new(&spec.guest);
    command.args(&spec.guest_arguments).env_clear();
    for name in &spec.env {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    for (name, value) in &spec.set_env {
        command.env(name, value);
    }
    command.env("PATH", GUEST_PATH);
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    command
}

fn exit_code(status: &ExitStatus) -> i32 {
    status
        .code()
        .or(status.signal().map(|signal| SIGNAL_STATUS_BASE + signal))
        .unwrap_or(FAILURE_STATUS)
}

fn parse(mut arguments: impl Iterator<Item = OsString>) -> io::Result<Spec> {
    let mut directives = Vec::new();
    let mut env = Vec::new();
    let mut set_env = Vec::new();
    let mut helpers: Vec<HelperSpec> = Vec::new();
    let mut max_open_files = None;
    let mut max_processes = None;
    let mut resource_limits = ResourceLimits::default();
    let mut cwd = None;
    let mut loopback = false;
    let mut noexec_writable = false;
    loop {
        let option = next_argument(&mut arguments)?;
        match option.to_str() {
            Some("--") => break,
            Some("--bind") => directives.push(Directive::Bind {
                source: PathBuf::from(next_argument(&mut arguments)?),
                target: next_text(&mut arguments)?,
            }),
            Some("--ro-bind") => directives.push(Directive::ReadOnlyBind {
                source: PathBuf::from(next_argument(&mut arguments)?),
                target: next_text(&mut arguments)?,
            }),
            Some("--tmpfs") => directives.push(Directive::Tmpfs {
                target: next_text(&mut arguments)?,
                max_bytes: next_limit(&mut arguments)?,
            }),
            Some("--max-open-files") => {
                set_once(&mut max_open_files, next_limit(&mut arguments)?, usage())?;
            }
            Some("--max-processes") => {
                set_once(&mut max_processes, next_limit(&mut arguments)?, usage())?;
            }
            Some(MAX_CPU_SECONDS) => {
                let seconds = next_limit(&mut arguments)?;
                set_once(&mut resource_limits.cpu_seconds, seconds, usage())?;
            }
            Some(MAX_ADDRESS_SPACE) => {
                let bytes = next_limit(&mut arguments)?;
                set_once(&mut resource_limits.address_space, bytes, usage())?;
            }
            Some(MAX_FILE_SIZE) => {
                let bytes = next_limit(&mut arguments)?;
                set_once(&mut resource_limits.file_size, bytes, usage())?;
            }
            Some("--cwd") => {
                let path = absolute_path(next_argument(&mut arguments)?)?;
                set_once(&mut cwd, path, usage())?;
            }
            Some("--env") => env.push(passable_name(next_text(&mut arguments)?)?),
            Some("--set-env") => set_env.push(parse_set_env(next_text(&mut arguments)?)?),
            Some("--loopback") if !loopback => loopback = true,
            Some(NOEXEC_WRITABLE) if !noexec_writable => noexec_writable = true,
            // `PlanBuilder::helper` rejects a relative program when the spec is validated, so the
            // launcher does not repeat that check here.
            Some("--helper") => helpers.push(HelperSpec {
                program: PathBuf::from(next_argument(&mut arguments)?),
                arguments: Vec::new(),
            }),
            Some("--helper-arg") => {
                let argument = next_argument(&mut arguments)?;
                let helper = helpers.last_mut().ok_or_else(usage)?;
                helper.arguments.push(argument);
            }
            _ => return Err(usage()),
        }
    }
    let guest = next_argument(&mut arguments)?;
    Ok(Spec {
        directives,
        max_open_files,
        max_processes,
        resource_limits,
        cwd,
        env,
        set_env,
        loopback,
        noexec_writable,
        helpers,
        guest,
        guest_arguments: arguments.collect(),
    })
}

/// Whether `name` may be copied from the host environment into the guest. `PATH` is refused
/// because the guest's `PATH` is fixed, and a name containing `=` or NUL cannot be represented in
/// an environment block.
pub(crate) fn is_passable_env_name(name: &str) -> bool {
    !name.is_empty() && name != "PATH" && !name.contains(['=', '\0']) && !is_proxy_env_name(name)
}

fn is_proxy_env_name(name: &str) -> bool {
    matches!(
        name,
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "FTP_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "WS_PROXY"
            | "WSS_PROXY"
            | "http_proxy"
            | "https_proxy"
            | "ftp_proxy"
            | "all_proxy"
            | "no_proxy"
            | "ws_proxy"
            | "wss_proxy"
    )
}

fn parse_set_env(argument: String) -> io::Result<(String, String)> {
    let (name, value) = argument.split_once('=').ok_or_else(usage)?;
    if name.is_empty() || name == "PATH" || name.contains(['=', '\0']) || value.contains('\0') {
        return Err(usage());
    }
    Ok((name.to_owned(), value.to_owned()))
}

/// Stores the value of a singular option, which may be given only once. A repeated option
/// returns `duplicate`.
pub(crate) fn set_once<T, E>(slot: &mut Option<T>, value: T, duplicate: E) -> Result<(), E> {
    if slot.is_some() {
        return Err(duplicate);
    }
    *slot = Some(value);
    Ok(())
}

fn absolute_path(value: OsString) -> io::Result<PathBuf> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(usage())
    }
}

fn passable_name(name: String) -> io::Result<String> {
    if is_passable_env_name(&name) {
        Ok(name)
    } else {
        Err(usage())
    }
}

fn next_argument(arguments: &mut impl Iterator<Item = OsString>) -> io::Result<OsString> {
    arguments.next().ok_or_else(usage)
}

fn next_text(arguments: &mut impl Iterator<Item = OsString>) -> io::Result<String> {
    next_argument(arguments)?.into_string().map_err(|_| usage())
}

fn next_limit(arguments: &mut impl Iterator<Item = OsString>) -> io::Result<NonZeroU64> {
    let parsed = next_text(arguments)?.parse::<u64>().map_err(|_| usage())?;
    NonZeroU64::new(parsed).ok_or_else(usage)
}

fn usage() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}
