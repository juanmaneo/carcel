use sandbox_perm::check;
use sandbox_types::{
    Access, Acl, AclEntry, AclSubject, Credentials, Metadata, NodeKind, ObjectId, VirtualGid,
    VirtualMode, VirtualUid,
};
use std::io::ErrorKind;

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
