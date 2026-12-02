//! Virtual permission checks and mode parsing without host permission changes.

use sandbox_types::{Access, AclSubject, Credentials, Metadata, VirtualMode};
use std::io;

/// Applies a coreutils-compatible chmod mode specification to virtual mode bits.
///
/// This delegates the entire specification to uutils' `uucore::mode::parse_chmod`;
/// it never reads or changes host filesystem permissions or the host umask.
/// Pass the sandbox's umask rather than relying on process-global host state.
/// Empty specifications and empty comma-separated clauses are no-ops, as in
/// that parser. Directory set-ID preservation also follows that parser.
///
/// # Errors
///
/// Returns the original uutils mode error, including its kind and byte span
/// relative to the complete specification, if parsing fails.
#[cfg(not(windows))]
pub fn apply_chmod_spec(
    current: VirtualMode,
    specification: &str,
    umask: VirtualMode,
    is_directory: bool,
) -> Result<VirtualMode, uucore::mode::ModeError> {
    let mode = uucore::mode::parse_chmod(
        u32::from(current.bits()),
        specification,
        is_directory,
        u32::from(umask.bits()),
    )?;
    // Only the twelve virtual permission bits are retained, so narrowing is lossless.
    Ok(VirtualMode::from_bits((mode & 0o7777) as u16))
}

/// Checks one access against virtual ACL entries or owner/group/other mode bits.
///
/// The first matching ACL entry decides access. If no entry matches, mode bits
/// apply. Only the supplied primary group is considered; UID zero has no bypass.
/// This does not inspect or change host permissions.
///
/// # Errors
///
/// Returns [`io::ErrorKind::PermissionDenied`] if the selected permissions do
/// not grant the requested access.
pub fn check(metadata: &Metadata, credentials: Credentials, access: Access) -> io::Result<()> {
    let requested = match access {
        Access::Read => VirtualMode::READ,
        Access::Write => VirtualMode::WRITE,
        Access::Execute => VirtualMode::EXECUTE,
    };
    if let Some(acl) = &metadata.acl {
        for entry in &acl.entries {
            let matches = match entry.subject {
                AclSubject::User(uid) => uid == credentials.uid,
                AclSubject::Group(gid) => gid == credentials.gid,
                AclSubject::Everyone => true,
            };
            if matches {
                return if entry.permissions.bits() & requested.bits() == requested.bits() {
                    Ok(())
                } else {
                    denied()
                };
            }
        }
    }
    let shift = if credentials.uid == metadata.uid {
        6
    } else if credentials.gid == metadata.gid {
        3
    } else {
        0
    };
    if (metadata.mode.bits() >> shift) & requested.bits() == requested.bits() {
        Ok(())
    } else {
        denied()
    }
}

fn denied<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "virtual permission denied",
    ))
}
