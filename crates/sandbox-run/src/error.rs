use std::io;

/// Failures while building or entering a sandbox root.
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
}

impl From<RunError> for io::Error {
    fn from(error: RunError) -> Self {
        let kind = match &error {
            RunError::InvalidTarget { .. } | RunError::ConflictingTarget { .. } => {
                io::ErrorKind::InvalidInput
            }
            RunError::Syscall { source, .. } => source.kind(),
        };
        io::Error::new(kind, error)
    }
}
