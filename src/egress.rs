use crate::run::{Directive, HelperSpec, Spec};
use sandbox_egress::{
    Destination, DestinationError, forward_connection, serve, serve_connection, wait_for_eof,
};
use std::{
    collections::hash_map::RandomState,
    env,
    ffi::OsString,
    fs::{self, Permissions},
    hash::{BuildHasher, Hasher},
    io::{self, PipeWriter, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    num::NonZeroU16,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// Internal command that runs the host-side allowlisted relay.
pub(crate) const RELAY_SUBCOMMAND: &str = "__relay";
/// Internal helper that bridges guest loopback TCP to the host-side relay socket.
pub(crate) const BRIDGE_SUBCOMMAND: &str = "__bridge";

const RELAY_DIRECTORY_TARGET: &str = "/run/carcel-egress";
const RELAY_SOCKET_NAME: &str = "relay.sock";
const GUEST_RELAY_SOCKET: &str = "/run/carcel-egress/relay.sock";
const CARCEL_TARGET: &str = "/carcel";
const BRIDGE_PORT: u16 = 3128;
const READY_LINE: &[u8] = b"ready\n";
const ACCEPT_POLL: Duration = Duration::from_millis(20);
/// The most diagnostics kept for the final report. Each guest connection can add one, so the rest
/// are counted instead of stored.
const MAX_REPORTS: usize = 64;

/// Errors from relay startup, its internal commands, and their shutdown.
#[derive(Debug, thiserror::Error)]
pub(crate) enum EgressError {
    #[error("invalid internal egress command arguments")]
    Usage,
    #[error("invalid egress destination `{text}`")]
    InvalidDestination {
        text: String,
        #[source]
        source: DestinationError,
    },
    #[error("egress operation `{context}` failed")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },

    #[error("egress relay did not print its readiness line")]
    RelayNotReady,
    #[error("egress relay exited unsuccessfully with status {status}")]
    RelayFailed { status: ExitStatus },
    #[error("egress control failed: {control}; writing diagnostics also failed: {reporting}")]
    ControlAndReporting {
        control: Box<Self>,
        reporting: io::Error,
    },
}

impl EgressError {
    fn io(context: &'static str, source: io::Error) -> Self {
        Self::Io { context, source }
    }
}

fn checked<T>(context: &'static str, result: io::Result<T>) -> Result<T, EgressError> {
    result.map_err(|source| EgressError::io(context, source))
}

/// A private directory prepared before any helper process is started.
pub(crate) struct RelayPlan {
    directory: PrivateDirectory,
    socket_path: PathBuf,
}

/// A started relay process. Closing its control pipe stops it after the guest and bridge have ended.
pub(crate) struct Relay {
    _directory: PrivateDirectory,
    child: Child,
    stdin: Option<PipeWriter>,
    finished: bool,
}

/// A host temporary directory that holds the relay's Unix socket.
struct PrivateDirectory {
    path: PathBuf,
}

trait ConnectionListener: Sync {
    type Connection: Send;

    fn accept_connection(&self) -> io::Result<Self::Connection>;
}

struct AcceptUntilControl<'a, L> {
    listener: &'a L,
    stopped: &'a AtomicBool,
}

impl RelayPlan {
    /// Creates a private socket directory without starting the relay process.
    pub(crate) fn prepare() -> Result<Self, EgressError> {
        let directory = PrivateDirectory::create()?;
        let socket_path = directory.path().join(RELAY_SOCKET_NAME);
        Ok(Self {
            directory,
            socket_path,
        })
    }

    /// Returns the host directory that must be bound read-only into the guest.
    pub(crate) fn directory(&self) -> &Path {
        self.directory.path()
    }

    /// Starts the relay and waits until its Unix socket is ready to accept connections.
    pub(crate) fn start(
        self,
        executable: &Path,
        allowed: &[Destination],
    ) -> Result<Relay, EgressError> {
        let (relay_stdin, stdin) = io::pipe()
            .map_err(|source| EgressError::io("create the host relay control pipe", source))?;
        let (mut stdout, relay_stdout) = io::pipe()
            .map_err(|source| EgressError::io("create the host relay readiness pipe", source))?;
        let mut command = Command::new(executable);
        // The relay needs no host environment, so it inherits none. Its executable is an absolute
        // path, so it does not need `PATH`.
        command
            .env_clear()
            .arg(RELAY_SUBCOMMAND)
            .arg(&self.socket_path)
            .args(allowed.iter().map(ToString::to_string))
            .stdin(Stdio::from(relay_stdin))
            .stdout(Stdio::from(relay_stdout));
        let child = command
            .spawn()
            .map_err(|source| EgressError::io("start the host relay", source))?;
        // Closing the parent's copies of the child's pipe ends makes an early exit read as EOF.
        drop(command);

        let relay = Relay {
            _directory: self.directory,
            child,
            stdin: Some(stdin),
            finished: false,
        };
        checked("read relay readiness", read_ready(&mut stdout)).and_then(|ready| {
            if ready {
                Ok(relay)
            } else {
                Err(EgressError::RelayNotReady)
            }
        })
    }
}

impl Relay {
    /// Stops the relay, waits for it, and reports an unsuccessful exit.
    pub(crate) fn finish(mut self) -> Result<(), EgressError> {
        drop(self.stdin.take());
        let status = self
            .child
            .wait()
            .map_err(|source| EgressError::io("wait for the host relay", source))?;
        self.finished = true;
        if status.success() {
            Ok(())
        } else {
            Err(EgressError::RelayFailed { status })
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if !self.finished {
            // Best-effort cleanup: a failed launch or readiness check must not orphan the relay.
            drop(self.stdin.take());
            drop(self.child.kill());
            drop(self.child.wait());
        }
    }
}

impl PrivateDirectory {
    fn create() -> Result<Self, EgressError> {
        let suffix = RandomState::new().build_hasher().finish();
        let path = env::temp_dir().join(format!(
            "carcel-egress-{}-{suffix:016x}",
            std::process::id()
        ));
        checked(
            "create the private relay directory",
            fs::DirBuilder::new().mode(0o700).create(&path),
        )
        .and_then(|()| {
            let directory = Self { path };
            checked(
                "secure the private relay directory",
                fs::set_permissions(&directory.path, Permissions::from_mode(0o700)),
            )
            .map(|()| directory)
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        // Best-effort cleanup: a stale private socket directory must not replace the jail result.
        drop(fs::remove_dir_all(&self.path));
    }
}

/// Adds the read-only relay socket and bridge helper to a validated jail spec.
pub(crate) fn configure(spec: &mut Spec, relay_directory: &Path, executable: &Path) {
    spec.directives.push(Directive::ReadOnlyBind {
        source: relay_directory.to_path_buf(),
        target: RELAY_DIRECTORY_TARGET.to_owned(),
    });
    spec.directives.push(Directive::ReadOnlyBind {
        source: executable.to_path_buf(),
        target: CARCEL_TARGET.to_owned(),
    });
    spec.loopback = true;
    spec.helpers.push(HelperSpec {
        program: PathBuf::from(CARCEL_TARGET),
        arguments: vec![
            OsString::from(BRIDGE_SUBCOMMAND),
            OsString::from(GUEST_RELAY_SOCKET),
            OsString::from(BRIDGE_PORT.to_string()),
        ],
    });
    spec.set_env.extend([
        (
            "HTTPS_PROXY".to_owned(),
            format!("http://127.0.0.1:{BRIDGE_PORT}"),
        ),
        (
            "https_proxy".to_owned(),
            format!("http://127.0.0.1:{BRIDGE_PORT}"),
        ),
    ]);
}

/// Runs the host relay's internal command and serves until its parent closes stdin.
pub(crate) fn run_relay(arguments: impl Iterator<Item = OsString>) -> Result<(), EgressError> {
    let (socket_path, allowed) = parse_relay_arguments(arguments)?;
    let listener = checked(
        "bind the host relay socket",
        UnixListener::bind(&socket_path),
    )?;
    checked(
        "secure the host relay socket",
        fs::set_permissions(&socket_path, Permissions::from_mode(0o600)),
    )
    .and_then(|()| {
        checked(
            "set the relay socket nonblocking",
            listener.set_nonblocking(true),
        )
    })
    .and_then(|()| announce_ready())?;

    let reports = Mutex::new(Reports::default());
    let control = serve_until_control_closes(
        &listener,
        |connection| {
            if let Err(error) = serve_connection(connection, &allowed) {
                store_report(&reports, format!("egress relay connection: {error}"));
            }
        },
        |error| store_report(&reports, format!("egress relay accept: {error}")),
    );
    finish_service(control, reports)
}

/// Runs the jailed TCP-to-Unix bridge's internal command until its helper pipe reaches EOF.
pub(crate) fn run_bridge(arguments: impl Iterator<Item = OsString>) -> Result<(), EgressError> {
    let (socket_path, port) = parse_bridge_arguments(arguments)?;
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.get());
    let listener = checked("bind the loopback proxy", TcpListener::bind(address))?;
    checked(
        "set the loopback proxy nonblocking",
        listener.set_nonblocking(true),
    )
    .and_then(|()| announce_ready())?;

    let reports = Mutex::new(Reports::default());
    let control = serve_until_control_closes(
        &listener,
        |connection| {
            if let Err(error) = forward_connection(connection, &socket_path) {
                store_report(&reports, format!("egress bridge connection: {error}"));
            }
        },
        |error| store_report(&reports, format!("egress bridge accept: {error}")),
    );
    finish_service(control, reports)
}

impl ConnectionListener for UnixListener {
    type Connection = UnixStream;

    fn accept_connection(&self) -> io::Result<Self::Connection> {
        self.accept().map(|(connection, _)| connection)
    }
}

impl ConnectionListener for TcpListener {
    type Connection = TcpStream;

    fn accept_connection(&self) -> io::Result<Self::Connection> {
        self.accept().map(|(connection, _)| connection)
    }
}

impl<L> Iterator for AcceptUntilControl<'_, L>
where
    L: ConnectionListener,
{
    type Item = io::Result<L::Connection>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.stopped.load(Ordering::Acquire) {
                return None;
            }
            match self.listener.accept_connection() {
                Ok(connection) => return Some(Ok(connection)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL);
                }
                Err(error) => return Some(Err(error)),
            }
        }
    }
}

fn parse_relay_arguments(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<(PathBuf, Vec<Destination>), EgressError> {
    let socket_path = PathBuf::from(arguments.next().ok_or(EgressError::Usage)?);
    if !socket_path.is_absolute() {
        return Err(EgressError::Usage);
    }
    let mut allowed = Vec::new();
    for argument in arguments {
        let text = argument.into_string().map_err(|_| EgressError::Usage)?;
        let destination = Destination::parse(&text)
            .map_err(|source| EgressError::InvalidDestination { text, source })?;
        allowed.push(destination);
    }
    if allowed.is_empty() {
        return Err(EgressError::Usage);
    }
    Ok((socket_path, allowed))
}

fn parse_bridge_arguments(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<(PathBuf, NonZeroU16), EgressError> {
    let socket_path = PathBuf::from(arguments.next().ok_or(EgressError::Usage)?);
    let port = arguments
        .next()
        .ok_or(EgressError::Usage)?
        .into_string()
        .map_err(|_| EgressError::Usage)?
        .parse::<NonZeroU16>()
        .map_err(|_| EgressError::Usage)?;
    if !socket_path.is_absolute() || arguments.next().is_some() {
        return Err(EgressError::Usage);
    }
    Ok((socket_path, port))
}

fn read_ready(reader: &mut impl Read) -> io::Result<bool> {
    let mut line = Vec::new();
    reader
        .take(READY_LINE.len() as u64)
        .read_to_end(&mut line)
        .map(|_| line == READY_LINE)
}

fn announce_ready() -> Result<(), EgressError> {
    io::stdout()
        .lock()
        .write_all(READY_LINE)
        .map_err(|source| EgressError::io("write helper readiness", source))
}

fn serve_until_control_closes<L, H, R>(listener: &L, handle: H, report: R) -> io::Result<()>
where
    L: ConnectionListener,
    H: Fn(L::Connection) + Sync,
    R: Fn(&io::Error) + Sync,
{
    let stopped = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            let accepted = AcceptUntilControl {
                listener,
                stopped: &stopped,
            };
            serve(accepted, &handle, &report);
        });
        // The control pipe is read on this thread, so its result is returned directly. The scoped
        // accept loop stops once `stopped` is set.
        let control = wait_for_eof(io::stdin());
        stopped.store(true, Ordering::Release);
        control
    })
}

#[derive(Default)]
struct Reports {
    messages: Vec<String>,
    suppressed: usize,
}

// Poisoning only means another thread panicked while holding the lock. The reports are only
// appended to or counted, so they are still complete and their messages must still be written.
fn store_report(reports: &Mutex<Reports>, message: String) {
    let mut guard = reports.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.messages.len() < MAX_REPORTS {
        guard.messages.push(message);
    } else {
        guard.suppressed += 1;
    }
}

fn finish_service(control: io::Result<()>, reports: Mutex<Reports>) -> Result<(), EgressError> {
    let Reports {
        mut messages,
        suppressed,
    } = reports.into_inner().unwrap_or_else(PoisonError::into_inner);
    if suppressed > 0 {
        messages.push(format!("{suppressed} more egress reports were not shown"));
    }
    let report = write_reports(messages);
    match (checked("read the egress control pipe", control), report) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(reporting)) => Err(EgressError::io(
            "write egress diagnostics to stderr",
            reporting,
        )),
        (Err(error), Err(reporting)) => Err(EgressError::ControlAndReporting {
            control: Box::new(error),
            reporting,
        }),
    }
}

fn write_reports(reports: Vec<String>) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    for report in reports {
        writeln!(stderr, "carcel: {report}")?;
    }
    Ok(())
}
