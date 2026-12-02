#![cfg(not(windows))]

use sandbox_perm::{apply_chmod_spec, check};
use sandbox_types::{
    Access, Acl, AclEntry, AclSubject, Credentials, Metadata, NodeKind, ObjectId, VirtualGid,
    VirtualMode, VirtualUid,
};
use std::io::ErrorKind;

#[test]
fn parses_numeric_modes_using_coreutils() {
    assert_eq!(
        apply_chmod_spec(
            VirtualMode::from_bits(0o600),
            "4755",
            VirtualMode::NONE,
            false,
        )
        .expect("the uutils parser should accept a valid numeric mode"),
        VirtualMode::from_bits(0o4755),
        "the numeric mode should include setuid and permission bits",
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
        .expect("the uutils parser should accept valid symbolic clauses"),
        VirtualMode::from_bits(0o760),
        "symbolic clauses should be sequential and use the supplied umask",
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
        .expect("the uutils parser should accept the directory mode"),
        VirtualMode::from_bits(0o2755),
        "short numeric directory modes should preserve setgid",
    );
}

#[test]
fn rejects_invalid_chmod_specifications_with_uutils_error_details() {
    let mode_error = apply_chmod_spec(
        VirtualMode::from_bits(0o644),
        "u+x,888",
        VirtualMode::NONE,
        false,
    )
    .expect_err("an invalid numeric clause should be rejected");

    assert_eq!(mode_error.kind, uucore::mode::ModeErrorKind::InvalidNumber);
    assert_eq!(
        mode_error.span,
        4..7,
        "the error span should use the full specification"
    );
}

#[test]
fn empty_specification_and_empty_clauses_are_uutils_no_ops() {
    assert_eq!(
        apply_chmod_spec(
            VirtualMode::from_bits(0o641),
            ",,",
            VirtualMode::NONE,
            false,
        )
        .expect("empty mode clauses should be accepted by uutils"),
        VirtualMode::from_bits(0o641),
        "empty mode clauses should leave virtual permissions unchanged",
    );
}

fn test_metadata() -> Metadata {
    Metadata {
        object_id: ObjectId(1),
        uid: VirtualUid(10),
        gid: VirtualGid(20),
        mode: VirtualMode::from_bits(0o640),
        acl: None,
        kind: NodeKind::File,
    }
}

#[test]
fn checks_owner_group_and_other_mode_bits() {
    let metadata = test_metadata();

    assert!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(10),
                gid: VirtualGid(99),
            },
            Access::Read,
        )
        .is_ok(),
        "the owner should inherit the owner's read bit"
    );
    assert!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(11),
                gid: VirtualGid(20),
            },
            Access::Read,
        )
        .is_ok(),
        "the group should inherit its read bit"
    );
    assert_eq!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(11),
                gid: VirtualGid(20),
            },
            Access::Write,
        )
        .expect_err("the group should not inherit owner's write permission")
        .kind(),
        ErrorKind::PermissionDenied,
        "the group write bit is unset",
    );
    assert_eq!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(11),
                gid: VirtualGid(21),
            },
            Access::Read,
        )
        .expect_err("other users should not inherit owner's read permission")
        .kind(),
        ErrorKind::PermissionDenied,
        "the other read bit is unset",
    );
}

#[test]
fn matching_acl_entry_is_authoritative() {
    let mut metadata = test_metadata();
    metadata.mode = VirtualMode::from_bits(0o777);
    metadata.acl = Some(Acl {
        entries: vec![AclEntry {
            subject: AclSubject::User(VirtualUid(11)),
            permissions: VirtualMode::NONE,
        }],
    });

    assert_eq!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(11),
                gid: VirtualGid(20),
            },
            Access::Read,
        )
        .expect_err("a matching ACL entry without read permission should deny access")
        .kind(),
        ErrorKind::PermissionDenied,
        "a matching ACL denial should not fall back to permissive mode bits",
    );
}

#[test]
fn matching_group_acl_entry_grants_execute_access() {
    let mut metadata = test_metadata();
    metadata.acl = Some(Acl {
        entries: vec![AclEntry {
            subject: AclSubject::Group(VirtualGid(20)),
            permissions: VirtualMode::EXECUTE,
        }],
    });

    assert!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(11),
                gid: VirtualGid(20),
            },
            Access::Execute,
        )
        .is_ok(),
        "the matching group ACL should grant execute access"
    );
}

#[test]
fn everyone_acl_entry_grants_write_access() {
    let mut metadata = test_metadata();
    metadata.acl = Some(Acl {
        entries: vec![AclEntry {
            subject: AclSubject::Everyone,
            permissions: VirtualMode::WRITE,
        }],
    });

    assert!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(11),
                gid: VirtualGid(21),
            },
            Access::Write,
        )
        .is_ok(),
        "the everyone ACL should grant write access"
    );
}

#[test]
fn unmatched_acl_entries_fall_back_to_virtual_mode_bits() {
    let mut metadata = test_metadata();
    metadata.acl = Some(Acl {
        entries: vec![AclEntry {
            subject: AclSubject::User(VirtualUid(12)),
            permissions: VirtualMode::NONE,
        }],
    });

    assert!(
        check(
            &metadata,
            Credentials {
                uid: VirtualUid(10),
                gid: VirtualGid(20),
            },
            Access::Read,
        )
        .is_ok(),
        "an unmatched ACL should defer to the owner's read bit"
    );
}
