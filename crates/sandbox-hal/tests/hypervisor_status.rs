use sandbox_hal::hypervisor::{HvError, Register, check_status};

#[test]
fn success_maps_to_ok() {
    assert_eq!(check_status(0), Ok(()), "0 is HV_SUCCESS");
}

#[test]
fn header_codes_map_to_variants() {
    let cases = [
        (0xfae9_4001_u32, HvError::Error),
        (0xfae9_4002, HvError::Busy),
        (0xfae9_4003, HvError::BadArgument),
        (0xfae9_4005, HvError::NoResources),
        (0xfae9_4006, HvError::NoDevice),
        (0xfae9_400f, HvError::Unsupported),
    ];
    for (code, expected) in cases {
        assert_eq!(
            check_status(code.cast_signed()),
            Err(expected),
            "{code:#x} should map to {expected:?}"
        );
    }
}

#[test]
fn undefined_code_is_preserved() {
    assert_eq!(
        check_status(7),
        Err(HvError::Unknown(7)),
        "unknown codes must be kept verbatim"
    );
}

#[test]
fn every_error_has_a_distinct_message() {
    let errors = [
        HvError::Error,
        HvError::Busy,
        HvError::BadArgument,
        HvError::NoResources,
        HvError::NoDevice,
        HvError::Unsupported,
        HvError::Unknown(7),
    ];
    let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
    for (index, message) in messages.iter().enumerate() {
        assert!(!message.is_empty(), "message must not be empty");
        assert_eq!(
            messages.iter().filter(|other| *other == message).count(),
            1,
            "message {index} should be unique"
        );
    }
    assert!(
        messages[6].contains("0x00000007"),
        "unknown message should show the code"
    );
    let as_error: &dyn std::error::Error = &errors[0];
    assert!(as_error.source().is_none(), "no nested cause");
}

#[test]
fn register_ids_match_header_order() {
    assert_eq!(Register::Rip.id(), 0, "HV_X86_RIP");
    assert_eq!(Register::Rflags.id(), 1, "HV_X86_RFLAGS");
    assert_eq!(Register::Rax.id(), 2, "HV_X86_RAX");
    assert_eq!(Register::Cs.id(), 18, "HV_X86_CS");
    assert_eq!(Register::Cr0.id(), 36, "HV_X86_CR0");
    assert_eq!(Register::Dr7.id(), 48, "HV_X86_DR7");
    assert_eq!(Register::Xcr0.id(), 50, "HV_X86_XCR0");
}
