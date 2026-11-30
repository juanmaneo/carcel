use sandbox_types::{Access, AclSubject, Credentials, Metadata, VirtualMode};
use std::io;

/// Applies a coreutils-compatible chmod mode specification to virtual mode bits.
///
/// This delegates parsing and mode semantics to uutils' `uucore::mode`; it never
/// reads or changes host filesystem permissions. Pass the sandbox's umask rather
/// than relying on process-global host state.
#[cfg(not(windows))]
pub fn apply_chmod_spec(
    current: VirtualMode,
    specification: &str,
    umask: VirtualMode,
    is_directory: bool,
) -> Result<VirtualMode, uucore::mode::ModeError> {
    let mut mode = u32::from(current.bits());
    for clause in specification.split(',') {
        mode = if clause.chars().any(|character| character.is_ascii_digit()) {
            uucore::mode::parse_numeric(mode, clause, is_directory)?
        } else {
            uucore::mode::parse_symbolic(mode, clause, u32::from(umask.bits()), is_directory)?
        };
    }
    Ok(VirtualMode::from_bits(mode as u16))
}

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

#[cfg(all(test, not(windows)))]
mod tests {
    use super::apply_chmod_spec;
    use sandbox_types::VirtualMode;

    #[test]
    fn parses_numeric_modes_using_coreutils() {
        assert_eq!(
            apply_chmod_spec(
                VirtualMode::from_bits(0o600),
                "4755",
                VirtualMode::NONE,
                false
            )
            .unwrap(),
            VirtualMode::from_bits(0o4755)
        );
    }

    #[test]
    fn parses_symbolic_modes_and_explicit_umask_using_coreutils() {
        assert_eq!(
            apply_chmod_spec(
                VirtualMode::from_bits(0o644),
                "u+x,g+w,o-r",
                VirtualMode::from_bits(0o027),
                false,
            )
            .unwrap(),
            VirtualMode::from_bits(0o760)
        );
    }

    #[test]
    fn preserves_directory_setgid_for_short_numeric_modes() {
        assert_eq!(
            apply_chmod_spec(
                VirtualMode::from_bits(0o2750),
                "755",
                VirtualMode::NONE,
                true,
            )
            .unwrap(),
            VirtualMode::from_bits(0o2755)
        );
    }

    #[test]
    fn rejects_invalid_chmod_specifications() {
        assert!(
            apply_chmod_spec(
                VirtualMode::from_bits(0o644),
                "888",
                VirtualMode::NONE,
                false,
            )
            .is_err()
        );
    }
}

fn denied<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "virtual permission denied",
    ))
}
