#[cfg(unix)]
use sandbox_jail::Limits;
#[cfg(unix)]
use sandbox_pal::Pal;
#[cfg(unix)]
use sandbox_pal_unix::UnixPal;
#[cfg(unix)]
use sandbox_types::{
    Metadata, NodeKind, OpenOptions, VirtualGid, VirtualMode, VirtualPath, VirtualUid,
};
#[cfg(unix)]
use sandbox_view::{Sandbox, ViewConfig, metadata_for};
#[cfg(unix)]
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
};

/// Host directories under ROOT, each exposed at the same name under the virtual `/`.
#[cfg(unix)]
const MOUNTS: [(&str, MountKind); 2] = [
    ("data", MountKind::ReadOnly),
    ("scratch", MountKind::ReadWrite),
];
#[cfg(unix)]
const DEFAULT_FILE_MODE: &str = "0644";
#[cfg(unix)]
const DIRECTORY_MODE: u16 = 0o755;
#[cfg(unix)]
const WRITE_PAYLOAD: &[u8] = b"sandbox write\n";

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MountKind {
    ReadOnly,
    ReadWrite,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Read,
    Write,
}

#[cfg(unix)]
impl Action {
    fn parse(option: &str) -> io::Result<Self> {
        match option {
            "--read" => Ok(Self::Read),
            "--write" => Ok(Self::Write),
            _ => Err(usage_error()),
        }
    }
}

#[cfg(target_os = "linux")]
mod egress;

#[cfg(target_os = "linux")]
mod jail;

#[cfg(target_os = "linux")]
mod run;

#[cfg(target_os = "linux")]
fn main() {
    let mut arguments = env::args_os().skip(1).peekable();
    match arguments.peek().and_then(|first| first.to_str()) {
        Some("run") => {
            arguments.next();
            match run::run(arguments) {
                Ok(code) => std::process::exit(code),
                Err(error) => exit_with(&error),
            }
        }
        Some("jail") => {
            arguments.next();
            match jail::run(arguments) {
                Ok(code) => std::process::exit(code),
                Err(error) => exit_with(&error),
            }
        }
        Some(run::ENTER_SUBCOMMAND) => {
            arguments.next();
            match run::enter(arguments) {
                Ok(code) => std::process::exit(code),
                Err(error) => exit_with(&error),
            }
        }
        Some(egress::RELAY_SUBCOMMAND) => {
            arguments.next();
            match egress::run_relay(arguments) {
                Ok(()) => std::process::exit(0),
                Err(error) => exit_with(&error),
            }
        }
        Some(egress::BRIDGE_SUBCOMMAND) => {
            arguments.next();
            match egress::run_bridge(arguments) {
                Ok(()) => std::process::exit(0),
                Err(error) => exit_with(&error),
            }
        }
        _ => read_write_or_exit(),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn main() {
    read_write_or_exit();
}

#[cfg(unix)]
fn read_write_or_exit() {
    if let Err(error) = run_read_write() {
        exit_with(&error);
    }
}

#[cfg(unix)]
fn exit_with(error: &dyn std::error::Error) -> ! {
    eprintln!("carcel: {error}");
    let mut cause = error.source();
    while let Some(source) = cause {
        eprintln!("  caused by: {source}");
        cause = source.source();
    }
    std::process::exit(1);
}

#[cfg(not(unix))]
fn main() {
    eprintln!("carcel: the Unix PAL is not available on this platform");
    std::process::exit(1);
}

#[cfg(unix)]
fn run_read_write() -> io::Result<()> {
    let mut arguments = env::args_os().skip(1);
    let root = arguments
        .next()
        .map(PathBuf::from)
        .ok_or_else(usage_error)?;
    let action = Action::parse(&next_utf8(&mut arguments)?)?;
    let guest_path = next_utf8(&mut arguments)?;
    let mode_spec = match arguments.next() {
        Some(value) => utf8(value)?,
        None => DEFAULT_FILE_MODE.to_owned(),
    };
    if arguments.next().is_some() {
        return Err(usage_error());
    }

    let virtual_path = VirtualPath::parse(&guest_path)?;
    let pal = UnixPal::new(root)?;
    let root_dir = pal.root_dir()?;
    let uid = VirtualUid(1000);
    let gid = VirtualGid(1000);
    let file_mode = sandbox_perm::apply_chmod_spec(
        VirtualMode::from_bits(0o644),
        &mode_spec,
        VirtualMode::NONE,
        NodeKind::File,
    )
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid mode {mode_spec}: {error}"),
        )
    })?;

    // Metadata is collected only for mounted paths. Unmounted host paths must stay
    // without metadata, otherwise the root mount would expose them.
    let mut metadata = Vec::new();
    if is_mounted(&virtual_path) {
        collect_guest_metadata(
            &pal,
            &root_dir,
            &virtual_path,
            uid,
            gid,
            file_mode,
            &mut metadata,
        )?;
    }

    let mut config = ViewConfig::default();
    for (name, kind) in MOUNTS {
        let target = format!("/{name}");
        match kind {
            MountKind::ReadOnly => config.read_only_bind(name, &target),
            MountKind::ReadWrite => config.bind(name, &target),
        };
    }
    config.hide("/secret");
    let credentials = sandbox_types::Credentials { uid, gid };
    let mut sandbox = Sandbox::with_config(pal, credentials, Limits::default(), config)?;
    for (path, entry) in metadata {
        sandbox.set_metadata(path, entry);
    }

    match action {
        Action::Read => copy_to_stdout(&sandbox, &virtual_path),
        Action::Write => write_payload(&sandbox, &virtual_path),
    }
}

#[cfg(unix)]
fn copy_to_stdout(sandbox: &Sandbox<UnixPal>, path: &VirtualPath) -> io::Result<()> {
    let file = sandbox.open(path, OpenOptions::read_only())?;
    let mut stdout = io::stdout();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = sandbox.read(&file, &mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        stdout.write_all(&buffer[..read])?;
    }
}

/// Truncates the target and writes the fixed payload. The target must already exist,
/// because metadata is only collected for existing host entries.
#[cfg(unix)]
fn write_payload(sandbox: &Sandbox<UnixPal>, path: &VirtualPath) -> io::Result<()> {
    let file = sandbox.open(
        path,
        OpenOptions {
            write: true,
            truncate: true,
            ..OpenOptions::EMPTY
        },
    )?;
    sandbox.write_all(&file, WRITE_PAYLOAD)
}

#[cfg(unix)]
fn is_mounted(path: &VirtualPath) -> bool {
    path.components()
        .first()
        .is_some_and(|first| MOUNTS.iter().any(|(name, _)| *name == first.as_str()))
}

/// Stats every component of a mounted guest path through the host directories, so each
/// ancestor that `Sandbox` checks for search permission has metadata.
#[cfg(unix)]
fn collect_guest_metadata(
    pal: &UnixPal,
    root_dir: &<UnixPal as Pal>::Dir,
    virtual_path: &VirtualPath,
    uid: VirtualUid,
    gid: VirtualGid,
    file_mode: VirtualMode,
    metadata: &mut Vec<(VirtualPath, Metadata)>,
) -> io::Result<()> {
    let components = virtual_path.components();
    let guest_paths = (1..=components.len()).filter_map(|count| virtual_path.prefix(count));
    let mut host_dir = root_dir.clone();
    for (index, (component, guest_path)) in components.iter().zip(guest_paths).enumerate() {
        let stat = pal.stat_at(&host_dir, component, false)?;
        let mode = if stat.kind == NodeKind::Directory {
            VirtualMode::from_bits(DIRECTORY_MODE)
        } else {
            file_mode
        };
        metadata.push((guest_path, metadata_for(stat, uid, gid, mode)));
        if index + 1 < components.len() {
            host_dir = pal.open_dir_at(&host_dir, component)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn utf8(value: OsString) -> io::Result<String> {
    value.into_string().map_err(|_| usage_error())
}

#[cfg(unix)]
fn next_utf8(arguments: &mut impl Iterator<Item = OsString>) -> io::Result<String> {
    utf8(arguments.next().ok_or_else(usage_error)?)
}

#[cfg(unix)]
fn usage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: carcel ROOT --read|--write VIRTUAL_PATH [MODE]; ROOT must contain data/ and scratch/",
    )
}
