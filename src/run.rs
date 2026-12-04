use sandbox_run::{PlanBuilder, launch};
use std::{
    collections::hash_map::RandomState,
    ffi::OsString,
    fs,
    hash::{BuildHasher, Hasher},
    io,
    num::NonZeroU64,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

/// Internal subcommand that runs inside the new namespaces. It is not a user-facing command.
pub const ENTER_SUBCOMMAND: &str = "__enter";

const USAGE: &str = "usage: carcel run [--max-open-files COUNT] [--bind SRC DST | --ro-bind SRC DST]... -- PROGRAM [ARG]...";

/// Exit status reported when a guest ends with neither an exit code nor a signal. Unix always
/// reports one of the two, so this is a fail-closed fallback that is not expected in practice.
const FAILURE_STATUS: i32 = 1;
/// Shell convention for a process killed by a signal: `128 + signal number`.
const SIGNAL_STATUS_BASE: i32 = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Directive {
    read_only: bool,
    source: PathBuf,
    target: String,
}

struct ParsedRun {
    directives: Vec<Directive>,
    max_open_files: Option<NonZeroU64>,
    guest: OsString,
    guest_arguments: Vec<OsString>,
}

/// Starts `PROGRAM` under fresh namespaces built from the bind directives and returns its status.
///
/// The directives are validated before any namespace exists. The launcher then re-executes
/// carcel inside the namespaces, where the same directives are validated and applied by
/// `enter`. The staging root that receives the mounts is created for this run and removed
/// afterwards.
///
/// # Errors
///
/// Returns an I/O error for malformed arguments, invalid or conflicting directives, a missing
/// `unshare`, or a failed staging directory.
pub fn run(arguments: impl Iterator<Item = OsString>) -> io::Result<i32> {
    let ParsedRun {
        directives,
        max_open_files,
        guest,
        guest_arguments,
    } = parse(arguments)?;
    build_plan(&directives, max_open_files)?;

    let staging = StagingRoot::create()?;
    let self_exe = std::env::current_exe()?;
    let mut enter_arguments = vec![OsString::from(ENTER_SUBCOMMAND), staging.path().into()];
    if let Some(limit) = max_open_files {
        enter_arguments.push(OsString::from("--max-open-files"));
        enter_arguments.push(OsString::from(limit.get().to_string()));
    }
    enter_arguments.extend(encode(&directives));
    enter_arguments.push(OsString::from("--"));
    enter_arguments.push(guest);
    enter_arguments.extend(guest_arguments);
    let status = launch(&self_exe, &enter_arguments)?;
    Ok(exit_code(&status))
}

/// Runs inside the namespaces: builds the root under the staging directory named by the first
/// argument, pivots into it, runs the guest as a child under the guest seccomp policy and
/// returns its exit status. The guest is not exec'd in place so that this process exits
/// normally.
///
/// # Errors
///
/// Returns an I/O error for malformed arguments, invalid directives, a failed mount, pivot, or
/// policy installation, or a guest that cannot be started.
pub fn enter(mut arguments: impl Iterator<Item = OsString>) -> io::Result<i32> {
    let new_root = PathBuf::from(arguments.next().ok_or_else(usage)?);
    let ParsedRun {
        directives,
        max_open_files,
        guest,
        guest_arguments,
    } = parse(arguments)?;
    let plan = build_plan(&directives, max_open_files)?;

    let mut command = Command::new(guest);
    command
        .args(guest_arguments)
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    let status = sandbox_run::enter(&plan, &new_root, command)?;
    Ok(exit_code(&status))
}

/// A staging directory that is removed when the run finishes.
struct StagingRoot {
    path: PathBuf,
}

impl StagingRoot {
    fn create() -> io::Result<Self> {
        // A random suffix keeps a stale directory left by a reused process id from colliding.
        // `RandomState` is seeded from the operating system, so the suffix is not predictable.
        let suffix = RandomState::new().build_hasher().finish();
        let path =
            std::env::temp_dir().join(format!("carcel-run-{}-{suffix:016x}", std::process::id()));
        fs::create_dir(&path)?;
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

fn build_plan(
    directives: &[Directive],
    max_open_files: Option<NonZeroU64>,
) -> io::Result<sandbox_run::Plan> {
    let mut builder = PlanBuilder::new();
    if let Some(limit) = max_open_files {
        builder.max_open_files(limit);
    }
    for directive in directives {
        if directive.read_only {
            builder.read_only_bind(&directive.source, &directive.target)?;
        } else {
            builder.bind(&directive.source, &directive.target)?;
        }
    }
    Ok(builder.build()?)
}

fn encode(directives: &[Directive]) -> Vec<OsString> {
    let mut encoded = Vec::with_capacity(directives.len() * 3);
    for directive in directives {
        let option = if directive.read_only {
            "--ro-bind"
        } else {
            "--bind"
        };
        encoded.push(OsString::from(option));
        encoded.push(directive.source.clone().into_os_string());
        encoded.push(OsString::from(&directive.target));
    }
    encoded
}

fn exit_code(status: &ExitStatus) -> i32 {
    status
        .code()
        .or(status.signal().map(|signal| SIGNAL_STATUS_BASE + signal))
        .unwrap_or(FAILURE_STATUS)
}

fn parse(mut arguments: impl Iterator<Item = OsString>) -> io::Result<ParsedRun> {
    let mut directives = Vec::new();
    let mut max_open_files = None;
    loop {
        let option = arguments.next().ok_or_else(usage)?;
        match option.to_str() {
            Some("--") => break,
            Some("--bind") => directives.push(take_directive(&mut arguments, false)?),
            Some("--ro-bind") => directives.push(take_directive(&mut arguments, true)?),
            Some("--max-open-files") => {
                if max_open_files.is_some() {
                    return Err(usage());
                }
                let value = arguments.next().ok_or_else(usage)?;
                max_open_files = Some(parse_limit(value)?);
            }
            _ => return Err(usage()),
        }
    }
    let guest = arguments.next().ok_or_else(usage)?;
    Ok(ParsedRun {
        directives,
        max_open_files,
        guest,
        guest_arguments: arguments.collect(),
    })
}

fn parse_limit(value: OsString) -> io::Result<NonZeroU64> {
    let text = value.into_string().map_err(|_| usage())?;
    let parsed = text.parse::<u64>().map_err(|_| usage())?;
    NonZeroU64::new(parsed).ok_or_else(usage)
}

fn take_directive(
    arguments: &mut impl Iterator<Item = OsString>,
    read_only: bool,
) -> io::Result<Directive> {
    let source = arguments.next().ok_or_else(usage)?;
    let target = arguments
        .next()
        .ok_or_else(usage)?
        .into_string()
        .map_err(|_| usage())?;
    Ok(Directive {
        read_only,
        source: PathBuf::from(source),
        target,
    })
}

fn usage() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}
