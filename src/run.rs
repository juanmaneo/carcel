use sandbox_run::{PlanBuilder, enter_namespace, launch_command};
use std::{
    ffi::OsString,
    fs, io,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

/// Internal subcommand that runs inside the new namespaces. It is not a user-facing command.
pub const ENTER_SUBCOMMAND: &str = "__enter";

const USAGE: &str = "usage: carcel run [--bind SRC DST | --ro-bind SRC DST]... -- PROGRAM [ARG]...";

/// Exit status reported when the guest cannot be waited on or has no code and no signal.
const FAILURE_STATUS: i32 = 1;
/// Shell convention for a process killed by a signal: `128 + signal number`.
const SIGNAL_STATUS_BASE: i32 = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Directive {
    read_only: bool,
    source: PathBuf,
    target: String,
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
    let (directives, program) = parse(arguments)?;
    build_plan(&directives)?;

    let staging = StagingRoot::create()?;
    let self_exe = std::env::current_exe()?;
    let mut enter_arguments = vec![OsString::from(ENTER_SUBCOMMAND), staging.path().into()];
    enter_arguments.extend(encode(&directives));
    enter_arguments.push(OsString::from("--"));
    enter_arguments.extend(program);
    let status = launch_command(&self_exe, &enter_arguments).status()?;
    Ok(exit_code(&status))
}

/// Runs inside the namespaces: builds the root under the staging directory named by the first
/// argument, pivots into it, runs the guest as a child and returns its exit status. The guest is
/// not exec'd in place so that this process exits normally.
///
/// # Errors
///
/// Returns an I/O error for malformed arguments, invalid directives, a failed mount or pivot,
/// or a guest that cannot be started.
pub fn enter(arguments: impl Iterator<Item = OsString>) -> io::Result<i32> {
    let mut arguments = arguments.peekable();
    let new_root = PathBuf::from(arguments.next().ok_or_else(usage)?);
    let (directives, program) = parse(arguments)?;
    let plan = build_plan(&directives)?;
    enter_namespace(&plan, &new_root)?;
    sandbox_hal::close_inherited_descriptors()?;

    let mut program = program.into_iter();
    let guest = program.next().ok_or_else(usage)?;
    let status = Command::new(guest)
        .args(program)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .status()?;
    Ok(exit_code(&status))
}

/// A staging directory that is removed when the run finishes.
struct StagingRoot {
    path: PathBuf,
}

impl StagingRoot {
    fn create() -> io::Result<Self> {
        // The name only has to be unique among concurrent runs, so the clock is enough. A clock
        // before the Unix epoch is not a state a sandbox launch can meaningfully recover from.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("carcel-run-{}-{nanos}", std::process::id()));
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

fn build_plan(directives: &[Directive]) -> io::Result<sandbox_run::Plan> {
    let mut builder = PlanBuilder::new();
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

fn exit_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    match status.signal() {
        Some(signal) => SIGNAL_STATUS_BASE + signal,
        None => FAILURE_STATUS,
    }
}

fn parse(
    mut arguments: impl Iterator<Item = OsString>,
) -> io::Result<(Vec<Directive>, Vec<OsString>)> {
    let mut directives = Vec::new();
    loop {
        let option = arguments.next().ok_or_else(usage)?;
        match option.to_str() {
            Some("--") => break,
            Some("--bind") => directives.push(take_directive(&mut arguments, false)?),
            Some("--ro-bind") => directives.push(take_directive(&mut arguments, true)?),
            _ => return Err(usage()),
        }
    }
    let program: Vec<OsString> = arguments.collect();
    if program.is_empty() {
        return Err(usage());
    }
    Ok((directives, program))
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
