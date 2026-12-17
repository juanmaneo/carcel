use std::error::Error as _;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;

/// Failures while building or entering a sandbox root, or while starting the guest.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// A mount target is not a valid virtual path.
    #[error("invalid mount target `{path}`")]
    InvalidTarget {
        path: String,
        #[source]
        source: io::Error,
    },
    /// A mount target is the root, or is nested in or equal to another mount target.
    #[error("mount target `{target}` conflicts with another mount")]
    ConflictingTarget { target: String },
    /// A resource limit uses the value Linux reserves for an unlimited resource.
    #[error("{resource} must be finite; u64::MAX means unlimited")]
    InfiniteResourceLimit { resource: &'static str },
    /// A system call inside the namespace failed.
    #[error("{context}")]
    Syscall {
        context: &'static str,
        #[source]
        source: io::Error,
    },
    /// The namespace launcher could not be started.
    #[error("could not start the namespace launcher")]
    Launch {
        #[source]
        source: io::Error,
    },
    /// The guest program could not be started.
    #[error("could not start the guest")]
    GuestStart {
        #[source]
        source: io::Error,
    },
    /// A helper program path is not absolute.
    #[error("helper program `{}` must be an absolute path", .program.display())]
    RelativeHelper { program: PathBuf },
    /// A helper could not be started or its readiness line could not be read.
    #[error("could not start helper `{}`", .program.display())]
    HelperStart {
        program: PathBuf,
        #[source]
        source: io::Error,
    },
    /// A helper did not print the required readiness line.
    #[error("helper `{}` did not print the required readiness line", .program.display())]
    HelperNotReady { program: PathBuf },
    /// A helper returned a non-success status after the guest exited.
    #[error("helper `{}` exited with {status}", .program.display())]
    HelperFailed {
        program: PathBuf,
        status: ExitStatus,
    },
    /// The guest failed to start and a helper also failed while shutting down.
    #[error("guest start failed ({guest}); helper shutdown also failed ({helper})")]
    GuestAndHelper {
        #[source]
        guest: Box<RunError>,
        helper: Box<RunError>,
    },
    /// This platform has no jail backend. The command is refused rather than run unjailed.
    #[error("no jail backend is available on this platform; refusing to run unjailed")]
    Unsupported,
}

impl From<RunError> for io::Error {
    /// Keeps the error kind of the cause and appends the cause to the message, so the OS error
    /// text such as `No such file or directory` reaches the user.
    fn from(error: RunError) -> Self {
        let kind = match &error {
            RunError::InvalidTarget { .. }
            | RunError::ConflictingTarget { .. }
            | RunError::RelativeHelper { .. }
            | RunError::InfiniteResourceLimit { .. } => io::ErrorKind::InvalidInput,
            RunError::Syscall { source, .. }
            | RunError::Launch { source }
            | RunError::GuestStart { source }
            | RunError::HelperStart { source, .. } => source.kind(),

            RunError::HelperNotReady { .. } => io::ErrorKind::UnexpectedEof,
            RunError::HelperFailed { .. } | RunError::GuestAndHelper { .. } => io::ErrorKind::Other,
            RunError::Unsupported => io::ErrorKind::Unsupported,
        };
        let message = match &error {
            RunError::GuestAndHelper { guest, helper } => format!(
                "{error}: guest cause: {}; helper cause: {}",
                error_chain(guest.as_ref()),
                error_chain(helper.as_ref())
            ),
            _ => match error.source() {
                Some(cause) => format!("{error}: {cause}"),
                None => error.to_string(),
            },
        };
        io::Error::new(kind, message)
    }
}

/// Formats an error and each preserved cause for the combined guest/helper failure.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(source) = cause {
        message.push_str(": ");
        message.push_str(&source.to_string());
        cause = source.source();
    }
    message
}
