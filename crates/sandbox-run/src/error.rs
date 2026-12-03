use std::error::Error as _;
use std::io;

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
    /// This platform has no jail backend. The command is refused rather than run unjailed.
    #[error("no jail backend is available on this platform; refusing to run unjailed")]
    Unsupported,
}

impl From<RunError> for io::Error {
    /// Keeps the error kind of the cause and appends the cause to the message, so the OS error
    /// text such as `No such file or directory` reaches the user.
    fn from(error: RunError) -> Self {
        let kind = match &error {
            RunError::InvalidTarget { .. } | RunError::ConflictingTarget { .. } => {
                io::ErrorKind::InvalidInput
            }
            RunError::Syscall { source, .. }
            | RunError::Launch { source }
            | RunError::GuestStart { source } => source.kind(),
            RunError::Unsupported => io::ErrorKind::Unsupported,
        };
        let message = match error.source() {
            Some(cause) => format!("{error}: {cause}"),
            None => error.to_string(),
        };
        io::Error::new(kind, message)
    }
}
