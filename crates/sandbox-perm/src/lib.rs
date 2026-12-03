//! Virtual permission checks and chmod mode parsing without host permission changes.

mod mode;

pub use mode::{ModeError, apply_chmod_spec};

use sandbox_types::{Access, AclSubject, Credentials, Metadata, VirtualMode};
use std::io;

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
