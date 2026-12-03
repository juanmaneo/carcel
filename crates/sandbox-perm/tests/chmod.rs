use sandbox_perm::{ModeError, apply_chmod_spec};
use sandbox_types::{NodeKind, VirtualMode};

fn chmod(current: u16, specification: &str, umask: u16, kind: NodeKind) -> Result<u16, ModeError> {
    apply_chmod_spec(
        VirtualMode::from_bits(current),
        specification,
        VirtualMode::from_bits(umask),
        kind,
    )
    .map(VirtualMode::bits)
}

fn file(current: u16, specification: &str) -> Result<u16, ModeError> {
    chmod(current, specification, 0, NodeKind::File)
}

fn directory(current: u16, specification: &str) -> Result<u16, ModeError> {
    chmod(current, specification, 0, NodeKind::Directory)
}

#[test]
fn numeric_modes_replace_all_bits() {
    let cases: &[(u16, &str, u16)] = &[
        (0o600, "4755", 0o4755),
        (0o7777, "644", 0o644),
        (0o7777, "0000", 0o000),
        (0o000, "7777", 0o7777),
        (0o000, "0123", 0o123),
        (0o000, "4567", 0o4567),
        (0o2750, "755", 0o755),
        (0o2750, "00000000000000000755", 0o755),
    ];
    for &(current, specification, expected) in cases {
        assert_eq!(
            file(current, specification),
            Ok(expected),
            "numeric mode {specification} on a file should replace the mode",
        );
    }
}

#[test]
fn numeric_directory_modes_keep_current_set_id_bits_when_short() {
    let cases: &[(u16, &str, u16)] = &[
        (0o2750, "755", 0o2755),
        (0o2750, "0755", 0o2755),
        (0o2750, "0", 0o2000),
        (0o2750, "1", 0o2001),
        (0o4755, "0", 0o4000),
        (0o4755, "2750", 0o6750),
        (0o2750, "4755", 0o6755),
        (0o2750, "00755", 0o755),
        (0o4755, "00755", 0o755),
    ];
    for &(current, specification, expected) in cases {
        assert_eq!(
            directory(current, specification),
            Ok(expected),
            "numeric mode {specification} on a directory should follow GNU chmod",
        );
    }
}

#[test]
fn numeric_file_modes_clear_set_id_bits_not_named() {
    assert_eq!(
        file(0o2750, "0755"),
        Ok(0o755),
        "a file should lose setgid when the numeric mode does not name it",
    );
}

#[test]
fn numeric_modes_reject_values_above_7777() {
    assert_eq!(
        file(0o644, "10000"),
        Err(ModeError::TooLarge { offset: 4 }),
        "a value above 7777 should be rejected at the digit that exceeds it",
    );
    assert_eq!(
        file(0o644, "77777"),
        Err(ModeError::TooLarge { offset: 4 }),
        "five significant octal digits should be rejected",
    );
}

#[test]
fn numeric_modes_reject_non_octal_digits() {
    let cases: &[(&str, ModeError)] = &[
        (
            "8",
            ModeError::InvalidDigit {
                digit: '8',
                offset: 0,
            },
        ),
        (
            "9",
            ModeError::InvalidDigit {
                digit: '9',
                offset: 0,
            },
        ),
        (
            "75x",
            ModeError::InvalidDigit {
                digit: 'x',
                offset: 2,
            },
        ),
        (
            "0755 ",
            ModeError::InvalidDigit {
                digit: ' ',
                offset: 4,
            },
        ),
    ];
    for &(specification, expected) in cases {
        assert_eq!(
            file(0o644, specification),
            Err(expected),
            "numeric mode {specification:?} should report its first invalid character",
        );
    }
}

#[test]
fn numeric_prefix_without_digits_is_a_permission_error() {
    assert_eq!(
        file(0o644, "+755"),
        Err(ModeError::InvalidPermission {
            permission: '7',
            offset: 1,
        }),
        "+755 should be rejected even though GNU chmod accepts it",
    );
    assert_eq!(
        file(0o644, "=644"),
        Err(ModeError::InvalidPermission {
            permission: '6',
            offset: 1,
        }),
        "=644 should be rejected even though GNU chmod accepts it",
    );
}

#[test]
fn symbolic_modes_apply_clauses_in_order() {
    let cases: &[(u16, &str, u16, u16)] = &[
        (0o644, "u+x", 0, 0o744),
        (0o644, "u+x,g+w,o-r", 0o027, 0o760),
        (0o600, "u+x,a+X", 0, 0o711),
        (0o641, "u+", 0, 0o641),
        (0o641, "+", 0, 0o641),
        (0o641, "=", 0, 0o000),
        (0o200, "u+r-w", 0, 0o400),
        (0o000, "uo+r", 0, 0o404),
        (0o777, "ug=", 0, 0o007),
        (0o7777, "a=", 0, 0o000),
        (0o644, "g=u,o=g", 0, 0o666),
        (0o644, "g+w=g", 0, 0o664),
        (0o644, "u=g+w", 0, 0o644),
    ];
    for &(current, specification, umask, expected) in cases {
        assert_eq!(
            chmod(current, specification, umask, NodeKind::File),
            Ok(expected),
            "symbolic mode {specification} should apply in order",
        );
    }
}

#[test]
fn umask_limits_only_clauses_without_a_user_class() {
    let cases: &[(u16, &str, u16, u16)] = &[
        (0o644, "+x", 0o022, 0o755),
        (0o644, "=rwx", 0o022, 0o755),
        (0o644, "=", 0o027, 0o000),
        (0o644, "+s", 0o022, 0o6644),
        (0o644, "+t", 0o022, 0o1644),
        (0o644, "u+x", 0o777, 0o744),
        (0o644, "+X", 0o022, 0o644),
    ];
    for &(current, specification, umask, expected) in cases {
        assert_eq!(
            chmod(current, specification, umask, NodeKind::File),
            Ok(expected),
            "umask {umask:03o} should only limit clauses without a user class",
        );
    }
}

#[test]
fn conditional_execute_applies_to_directories_or_existing_execute_bits() {
    assert_eq!(
        directory(0o600, "a+X"),
        Ok(0o711),
        "X should set execute bits on a directory",
    );
    assert_eq!(
        file(0o600, "+X"),
        Ok(0o600),
        "X should not set execute bits on a file with none",
    );
    assert_eq!(
        file(0o610, "a+X"),
        Ok(0o711),
        "X should set execute bits on a file that already has one",
    );
    assert_eq!(
        file(0o644, "a-X"),
        Ok(0o644),
        "X should not remove execute bits that are not set",
    );
}

#[test]
fn set_id_bits_follow_the_user_class_and_node_kind() {
    let cases: &[(u16, &str, u16)] = &[
        (0o4755, "u=rwx", 0o755),
        (0o2755, "g=rx", 0o755),
        (0o4755, "u-s", 0o755),
        (0o6755, "-s", 0o755),
        (0o6755, "o-s", 0o6755),
        (0o4755, "u+x", 0o4755),
        (0o4755, "=", 0o000),
        (0o1777, "o=", 0o770),
        (0o1777, "o=rx", 0o775),
        (0o1777, "-t", 0o777),
        (0o644, "u+t", 0o644),
        (0o644, "g+t", 0o644),
        (0o644, "a+t", 0o1644),
        (0o644, "o+t", 0o1644),
        (0o644, "o+s", 0o644),
        (0o644, "+s", 0o6644),
    ];
    for &(current, specification, expected) in cases {
        assert_eq!(
            file(current, specification),
            Ok(expected),
            "symbolic mode {specification} on a file should follow GNU chmod",
        );
    }
}

#[test]
fn directory_set_id_bits_change_only_when_named_with_s() {
    let cases: &[(u16, &str, u16)] = &[
        (0o2750, "g-s", 0o750),
        (0o2750, "u+s", 0o6750),
        (0o2750, "g=w", 0o2720),
        (0o2750, "+w", 0o2772),
        (0o2750, "u=r", 0o2450),
        (0o4750, "u=rwx", 0o4750),
        (0o1777, "o=", 0o770),
    ];
    for &(current, specification, expected) in cases {
        assert_eq!(
            chmod(current, specification, 0, NodeKind::Directory),
            Ok(expected),
            "symbolic mode {specification} on a directory should follow GNU chmod",
        );
    }
    assert_eq!(
        chmod(0o2750, "=rwx", 0, NodeKind::Directory),
        Ok(0o2777),
        "=rwx should keep the directory's setgid bit",
    );
}

#[test]
fn copy_clauses_read_the_mode_before_their_own_operation() {
    let cases: &[(u16, &str, u16)] = &[
        (0o644, "g=u", 0o664),
        (0o644, "g+u", 0o664),
        (0o644, "o-g", 0o640),
        (0o641, "u=o", 0o141),
        (0o641, "g+o", 0o651),
        (0o641, "o=o", 0o641),
        (0o640, "g=o", 0o600),
    ];
    for &(current, specification, expected) in cases {
        assert_eq!(
            file(current, specification),
            Ok(expected),
            "copy clause {specification} should replicate the source class",
        );
    }
}

#[test]
fn empty_specification_is_rejected() {
    assert_eq!(
        file(0o644, ""),
        Err(ModeError::EmptyClause { offset: 0 }),
        "an empty specification should be an error",
    );
}

#[test]
fn empty_clauses_are_rejected_with_their_offset() {
    let cases: &[(&str, usize)] = &[(",u+x", 0), ("u+x,", 4), ("u+x,,g+w", 4)];
    for &(specification, offset) in cases {
        assert_eq!(
            file(0o644, specification),
            Err(ModeError::EmptyClause { offset }),
            "specification {specification:?} should report its empty clause",
        );
    }
}

#[test]
fn clauses_without_an_operator_are_rejected() {
    let cases: &[(&str, ModeError)] = &[
        ("u", ModeError::MissingOperator { offset: 1 }),
        ("a", ModeError::MissingOperator { offset: 1 }),
        ("u+x,a", ModeError::MissingOperator { offset: 5 }),
        ("u+x,888", ModeError::MissingOperator { offset: 4 }),
    ];
    for &(specification, expected) in cases {
        assert_eq!(
            file(0o644, specification),
            Err(expected),
            "specification {specification:?} should report the missing operator",
        );
    }
}

#[test]
fn unknown_user_classes_are_rejected() {
    let cases: &[(&str, ModeError)] = &[
        (
            "z+r",
            ModeError::UnknownWho {
                who: 'z',
                offset: 0,
            },
        ),
        (
            "u*r",
            ModeError::UnknownWho {
                who: '*',
                offset: 1,
            },
        ),
        (
            "ux",
            ModeError::UnknownWho {
                who: 'x',
                offset: 1,
            },
        ),
        (
            " u+x",
            ModeError::UnknownWho {
                who: ' ',
                offset: 0,
            },
        ),
        (
            "u+x,g+w,z",
            ModeError::UnknownWho {
                who: 'z',
                offset: 8,
            },
        ),
        (
            "u+x,\u{e9}",
            ModeError::UnknownWho {
                who: '\u{e9}',
                offset: 4,
            },
        ),
    ];
    for &(specification, expected) in cases {
        assert_eq!(
            file(0o644, specification),
            Err(expected),
            "specification {specification:?} should report the unknown user class",
        );
    }
}

#[test]
fn unknown_or_misplaced_permissions_are_rejected() {
    let cases: &[(&str, ModeError)] = &[
        (
            "u+q",
            ModeError::InvalidPermission {
                permission: 'q',
                offset: 2,
            },
        ),
        (
            "u+gx",
            ModeError::InvalidPermission {
                permission: 'x',
                offset: 3,
            },
        ),
        (
            "u=gx",
            ModeError::InvalidPermission {
                permission: 'x',
                offset: 3,
            },
        ),
        (
            "u+ru",
            ModeError::InvalidPermission {
                permission: 'u',
                offset: 3,
            },
        ),
        (
            "u+x7",
            ModeError::InvalidPermission {
                permission: '7',
                offset: 3,
            },
        ),
        (
            "u+x,g+w,o+\u{e9}",
            ModeError::InvalidPermission {
                permission: '\u{e9}',
                offset: 10,
            },
        ),
    ];
    for &(specification, expected) in cases {
        assert_eq!(
            file(0o644, specification),
            Err(expected),
            "specification {specification:?} should report the invalid permission",
        );
    }
}

#[test]
fn errors_in_later_operations_of_a_clause_are_reported() {
    assert_eq!(
        file(0o644, "u+x-q"),
        Err(ModeError::InvalidPermission {
            permission: 'q',
            offset: 4,
        }),
        "an invalid permission after a second operator should be reported at its offset",
    );
    assert_eq!(
        file(0o644, "u+x=r*"),
        Err(ModeError::InvalidPermission {
            permission: '*',
            offset: 5,
        }),
        "an invalid permission after a third operator should be reported at its offset",
    );
    assert_eq!(
        file(0o644, "u+x*r"),
        Err(ModeError::InvalidPermission {
            permission: '*',
            offset: 3,
        }),
        "a character after permissions that is not an operator should be an invalid permission",
    );
}

#[test]
fn errors_are_displayed_with_their_offsets() {
    let cases: &[(ModeError, &str)] = &[
        (
            ModeError::EmptyClause { offset: 4 },
            "empty mode clause at byte 4",
        ),
        (
            ModeError::InvalidDigit {
                digit: '8',
                offset: 1,
            },
            "invalid octal digit '8' at byte 1",
        ),
        (
            ModeError::TooLarge { offset: 4 },
            "numeric mode exceeds 7777 at byte 4",
        ),
        (
            ModeError::UnknownWho {
                who: 'z',
                offset: 0,
            },
            "unknown user class 'z' at byte 0",
        ),
        (
            ModeError::MissingOperator { offset: 1 },
            "missing operator (+, -, or =) at byte 1",
        ),
        (
            ModeError::InvalidPermission {
                permission: 'q',
                offset: 2,
            },
            "invalid permission 'q' at byte 2",
        ),
    ];
    for &(error, message) in cases {
        assert_eq!(
            error.to_string(),
            message,
            "the error should describe its offset",
        );
    }
}
