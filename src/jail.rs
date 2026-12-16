//! `carcel jail`: runs one command with the project directory as its only writable tree.
//!
//! The guest sees the project at `/project`, read-only unless the policy grants write access, plus
//! the system directories and device nodes that it needs to run programs. It starts in `/project`
//! with an empty environment, and every resource limit applies. An optional TOML policy, passed
//! with `--config`, changes the project access, the limits, the passed environment variables, and
//! the extra mounts. Without a policy the defaults apply.

use crate::egress::{self, EgressError};
use crate::run::{
    Directive, ResourceLimits, Spec, execute, is_passable_env_name, set_once, validate_spec,
};
use sandbox_egress::{Destination, DestinationError};
use serde::Deserialize;
use std::{
    ffi::OsString,
    fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

/// Where the project appears in the guest. The guest also starts its working directory there.
const PROJECT_TARGET: &str = "/project";
const TMP_TARGET: &str = "/tmp";
/// Host paths that the guest sees at the same path. Device nodes are bound one at a time, so the
/// guest gets no other device. `/dev/null` stays writable, because a read-only `/dev/null` would
/// make `2>/dev/null` fail.
const FIXED_BINDS: [(Access, &str); 8] = [
    (Access::ReadOnly, "/usr"),
    (Access::ReadOnly, "/bin"),
    (Access::ReadOnly, "/lib"),
    (Access::ReadOnly, "/lib64"),
    (Access::ReadOnly, "/dev/zero"),
    (Access::ReadOnly, "/dev/random"),
    (Access::ReadOnly, "/dev/urandom"),
    (Access::ReadWrite, "/dev/null"),
];

const DEFAULT_MAX_OPEN_FILES: u64 = 1024;
const DEFAULT_MAX_PROCESSES: u64 = 128;
const DEFAULT_TMP_BYTES: u64 = 64 * 1024 * 1024;

/// Failures of `carcel jail`, from the arguments through the policy file to the launch.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JailError {
    #[error("usage: carcel jail [--config FILE] PROJECT -- COMMAND [ARG]...")]
    Usage,
    #[error("could not resolve `{}`", .path.display())]
    Resolve {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not read policy file `{}`", .path.display())]
    ReadPolicy {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid policy file `{}`", .path.display())]
    ParsePolicy {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("project `{}` is not a directory", .path.display())]
    ProjectNotDirectory { path: PathBuf },
    #[error("mount source `{}` must be an absolute path", .path.display())]
    RelativeMountSource { path: PathBuf },
    #[error("`{name}` must be greater than zero")]
    ZeroLimit { name: &'static str },
    #[error("`env.pass` entry `{name}` cannot be passed to the guest")]
    InvalidEnvName { name: String },
    #[error("invalid `egress.allow` entry `{entry}`")]
    InvalidEgressEntry {
        entry: String,
        #[source]
        source: DestinationError,
    },
    #[error("jail launch failed: {launch}; egress relay shutdown failed: {egress}")]
    RunAndEgress {
        launch: io::Error,
        egress: EgressError,
    },
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("policy file `{}` is inside the writable path `{}`", .policy.display(), .writable.display())]
    PolicyWritable { policy: PathBuf, writable: PathBuf },
    #[error("carcel executable `{}` is inside the writable path `{}`", .executable.display(), .writable.display())]
    ExecutableWritable {
        executable: PathBuf,
        writable: PathBuf,
    },
    #[error(transparent)]
    Run(#[from] io::Error),
}

/// Filesystem access granted to a tree.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Access {
    /// The tree is visible, and the guest cannot write to it.
    #[default]
    ReadOnly,
    /// The guest can write to the tree.
    ReadWrite,
}

/// The policy file. Every key is optional, and an unknown key is an error, so a typo cannot widen
/// the guest's access without notice.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    project: ProjectPolicy,
    limits: LimitsPolicy,
    filesystem: FilesystemPolicy,
    env: EnvPolicy,
    egress: EgressPolicy,
    #[serde(rename = "mount")]
    mounts: Vec<MountPolicy>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ProjectPolicy {
    access: Access,
}

/// Resource limits. A zero value is rejected when the spec is built, because it would leave the
/// guest unable to open files, create processes, write to `/tmp`, run, map memory, or write a
/// file. The CPU, address-space, and file-size limits have no default, because no single value
/// suits both short commands and long builds; without them the host's limits apply.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct LimitsPolicy {
    max_open_files: u64,
    max_processes: u64,
    tmp_bytes: u64,
    max_cpu_seconds: Option<u64>,
    max_address_space: Option<u64>,
    max_file_size: Option<u64>,
}

impl Default for LimitsPolicy {
    fn default() -> Self {
        Self {
            max_open_files: DEFAULT_MAX_OPEN_FILES,
            max_processes: DEFAULT_MAX_PROCESSES,
            tmp_bytes: DEFAULT_TMP_BYTES,
            max_cpu_seconds: None,
            max_address_space: None,
            max_file_size: None,
        }
    }
}

/// How the guest's trees are mounted beyond their access mode.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FilesystemPolicy {
    /// Mounts every writable tree `noexec`. Off by default, because building and running a
    /// program in a writable project needs exec. `/tmp` is always `noexec`.
    noexec_writable: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct EnvPolicy {
    /// Host variables copied into the guest when they are set on the host.
    pass: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct EgressPolicy {
    allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MountPolicy {
    source: PathBuf,
    target: String,
    #[serde(default)]
    access: Access,
}

/// The command line after `carcel jail`: `[--config FILE] PROJECT -- COMMAND [ARG]...`.
#[derive(Debug)]
struct Request {
    config: Option<PathBuf>,
    project: PathBuf,
    guest: OsString,
    guest_arguments: Vec<OsString>,
}

impl Request {
    fn parse(mut arguments: impl Iterator<Item = OsString>) -> Result<Self, JailError> {
        let mut config = None;
        let project = loop {
            let argument = arguments.next().ok_or(JailError::Usage)?;
            match argument.to_str() {
                Some("--config") => {
                    let value = arguments.next().ok_or(JailError::Usage)?;
                    set_once(&mut config, PathBuf::from(value), JailError::Usage)?;
                }
                Some(option) if option.starts_with("--") => return Err(JailError::Usage),
                _ => break argument,
            }
        };
        let separator = arguments.next().ok_or(JailError::Usage)?;
        if separator != "--" {
            return Err(JailError::Usage);
        }
        let guest = arguments.next().ok_or(JailError::Usage)?;
        Ok(Self {
            config,
            project: PathBuf::from(project),
            guest,
            guest_arguments: arguments.collect(),
        })
    }
}

/// Runs the guest that `arguments` describe and returns its exit status.
///
/// # Errors
///
/// Returns a [`JailError`] for malformed arguments, an unreadable or invalid policy file, a
/// project or mount source that cannot be resolved, a writable policy file or carcel executable,
/// or a failed launch.
pub(crate) fn run(arguments: impl Iterator<Item = OsString>) -> Result<i32, JailError> {
    // Read once, so the path checked against the writable grants is the path that every host-side
    // launch uses. The kernel reports `/proc/self/exe` as a resolved path, so it compares directly
    // with the canonical grant paths.
    let executable = std::env::current_exe()?;
    let request = Request::parse(arguments)?;
    let config = request.config.as_deref().map(resolve).transpose()?;
    let policy = load_policy(config.as_deref())?;
    let (mut spec, allowed) = build_spec(request, policy, config.as_deref(), &executable)?;
    if allowed.is_empty() {
        return Ok(execute(spec, &executable)?);
    }

    let relay_plan = egress::RelayPlan::prepare()?;
    egress::configure(&mut spec, relay_plan.directory(), &executable);
    validate_spec(&spec)?;
    let relay = relay_plan.start(&executable, &allowed)?;
    let launch = execute(spec, &executable);
    let shutdown = relay.finish();
    match (launch, shutdown) {
        (Ok(code), Ok(())) => Ok(code),
        (Err(launch), Ok(())) => Err(JailError::Run(launch)),
        (Ok(_), Err(egress)) => Err(JailError::Egress(egress)),
        (Err(launch), Err(egress)) => Err(JailError::RunAndEgress { launch, egress }),
    }
}

fn load_policy(config: Option<&Path>) -> Result<Policy, JailError> {
    let Some(path) = config else {
        return Ok(Policy::default());
    };
    let text = fs::read_to_string(path).map_err(|source| JailError::ReadPolicy {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str(&text).map_err(|source| JailError::ParsePolicy {
        path: path.to_path_buf(),
        source,
    })
}

/// Builds the launcher spec from the request and the policy. Host paths are resolved here, so the
/// launcher receives canonical sources. A policy file inside a tree the guest can write is refused,
/// because the guest could rewrite the policy that the next run reads. The running carcel
/// executable is refused for the same reason, because the host runs it again on every launch.
fn build_spec(
    request: Request,
    policy: Policy,
    config: Option<&Path>,
    executable: &Path,
) -> Result<(Spec, Vec<Destination>), JailError> {
    let allowed = policy
        .egress
        .allow
        .into_iter()
        .map(|entry| {
            Destination::parse(&entry)
                .map_err(|source| JailError::InvalidEgressEntry { entry, source })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let project = resolve(&request.project)?;
    if !project.is_dir() {
        return Err(JailError::ProjectNotDirectory { path: project });
    }
    let max_open_files = positive("limits.max_open_files", policy.limits.max_open_files)?;
    let max_processes = positive("limits.max_processes", policy.limits.max_processes)?;
    let tmp_bytes = positive("limits.tmp_bytes", policy.limits.tmp_bytes)?;
    let resource_limits = ResourceLimits {
        cpu_seconds: optional_positive("limits.max_cpu_seconds", policy.limits.max_cpu_seconds)?,
        address_space: optional_positive(
            "limits.max_address_space",
            policy.limits.max_address_space,
        )?,
        file_size: optional_positive("limits.max_file_size", policy.limits.max_file_size)?,
    };
    if let Some(name) = policy
        .env
        .pass
        .iter()
        .find(|name| !is_passable_env_name(name))
    {
        return Err(JailError::InvalidEnvName { name: name.clone() });
    }

    let mut writable = Vec::new();
    if policy.project.access == Access::ReadWrite {
        writable.push(project.clone());
    }
    let mut directives = vec![grant(policy.project.access, project, PROJECT_TARGET)];
    for (access, path) in FIXED_BINDS {
        directives.push(grant(access, PathBuf::from(path), path));
    }
    directives.push(Directive::Tmpfs {
        target: TMP_TARGET.to_owned(),
        max_bytes: tmp_bytes,
    });
    for mount in policy.mounts {
        if !mount.source.is_absolute() {
            return Err(JailError::RelativeMountSource { path: mount.source });
        }
        let source = resolve(&mount.source)?;
        if mount.access == Access::ReadWrite {
            writable.push(source.clone());
        }
        directives.push(grant(mount.access, source, &mount.target));
    }
    if let Some(policy_path) = config
        && let Some(writable_path) = writable.iter().find(|path| policy_path.starts_with(path))
    {
        return Err(JailError::PolicyWritable {
            policy: policy_path.to_path_buf(),
            writable: writable_path.clone(),
        });
    }
    if let Some(writable_path) = writable.iter().find(|path| executable.starts_with(path)) {
        return Err(JailError::ExecutableWritable {
            executable: executable.to_path_buf(),
            writable: writable_path.clone(),
        });
    }

    Ok((
        Spec {
            directives,
            max_open_files: Some(max_open_files),
            max_processes: Some(max_processes),
            resource_limits,
            cwd: Some(PathBuf::from(PROJECT_TARGET)),
            env: policy.env.pass,
            set_env: Vec::new(),
            loopback: false,
            noexec_writable: policy.filesystem.noexec_writable,
            helpers: Vec::new(),
            guest: request.guest,
            guest_arguments: request.guest_arguments,
        },
        allowed,
    ))
}

/// Exposes `source` at `target`: read-only for [`Access::ReadOnly`], writable for
/// [`Access::ReadWrite`].
fn grant(access: Access, source: PathBuf, target: &str) -> Directive {
    match access {
        Access::ReadOnly => Directive::ReadOnlyBind {
            source,
            target: target.to_owned(),
        },
        Access::ReadWrite => Directive::Bind {
            source,
            target: target.to_owned(),
        },
    }
}

/// Returns `value` as a limit that must be positive. `name` is the policy key, so the error names
/// the limit that is zero.
fn positive(name: &'static str, value: u64) -> Result<NonZeroU64, JailError> {
    NonZeroU64::new(value).ok_or(JailError::ZeroLimit { name })
}

/// Returns an optional limit, which must be positive when it is set.
fn optional_positive(
    name: &'static str,
    value: Option<u64>,
) -> Result<Option<NonZeroU64>, JailError> {
    value.map(|limit| positive(name, limit)).transpose()
}

/// Resolves `path` to a canonical host path, following symbolic links.
fn resolve(path: &Path) -> Result<PathBuf, JailError> {
    fs::canonicalize(path).map_err(|source| JailError::Resolve {
        path: path.to_path_buf(),
        source,
    })
}
