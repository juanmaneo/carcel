use core::error::Error;

use minivm::{ElfError, ElfLoadError};

#[derive(Debug, thiserror::Error)]
#[error("backend refused the range")]
struct BackendRefused;

#[test]
fn every_elf_error_variant_has_its_documented_message() {
    let expected = [
        (
            ElfError::TruncatedHeader,
            "ELF image is shorter than its 64-byte header",
        ),
        (ElfError::InvalidMagic, "ELF magic bytes are invalid"),
        (ElfError::UnsupportedClass, "ELF image is not ELF64"),
        (
            ElfError::UnsupportedEndianness,
            "ELF image is not little-endian",
        ),
        (
            ElfError::UnsupportedVersion,
            "ELF identification or header version is unsupported",
        ),
        (
            ElfError::UnsupportedType,
            "ELF image is not a static executable (ET_EXEC)",
        ),
        (ElfError::UnsupportedMachine, "ELF image is not x86_64"),
        (
            ElfError::InvalidHeaderSize,
            "ELF header size is not 64 bytes",
        ),
        (
            ElfError::InvalidProgramHeaderSize,
            "ELF program header size is not 56 bytes",
        ),
        (
            ElfError::InvalidProgramHeaderTable,
            "ELF program header table is missing, overflows, or lies outside the image",
        ),
        (
            ElfError::NoProgramHeaders,
            "ELF image has no program headers",
        ),
        (
            ElfError::TooManyProgramHeaders,
            "ELF image exceeds the program header limit",
        ),
        (
            ElfError::UnsupportedProgramHeader,
            "ELF image requests an interpreter, which is not supported",
        ),
        (
            ElfError::InvalidNote,
            "ELF PT_NOTE segment is malformed or holds a duplicate Xen PVH note",
        ),
        (
            ElfError::NoLoadSegments,
            "ELF image has no loadable segments",
        ),
        (
            ElfError::InvalidLoadSegment,
            "ELF load segment has an invalid range, size, or alignment",
        ),
        (
            ElfError::UnsupportedSegmentFlags,
            "ELF load segment requests flags outside read, write, and execute",
        ),
        (
            ElfError::WritableExecutableSegment,
            "ELF load segment is both writable and executable",
        ),
        (
            ElfError::OverlappingLoadSegments,
            "ELF load segments overlap",
        ),
        (
            ElfError::EntryNotExecutable,
            "ELF entry point is not inside an executable load segment",
        ),
    ];
    for (variant, message) in expected {
        assert_eq!(
            variant.to_string(),
            message,
            "{variant:?} should display its documented message"
        );
    }
}

#[test]
fn elf_error_has_no_source_because_it_is_a_leaf() {
    assert!(
        ElfError::InvalidMagic.source().is_none(),
        "ElfError is the root cause and should have no source"
    );
}

#[test]
fn write_failure_displays_its_address_and_exposes_the_backend_error() {
    let error = ElfLoadError::Write {
        address: 0x10_0000,
        error: BackendRefused,
    };
    assert_eq!(
        error.to_string(),
        "could not write guest memory at 0x100000",
        "a write failure should name the guest physical address in hex"
    );
    let source = error
        .source()
        .expect("a write failure should expose the backend error as its source");
    assert_eq!(
        source.to_string(),
        "backend refused the range",
        "the source should be the backend's own error"
    );
}

#[test]
fn zero_failure_displays_its_address_and_exposes_the_backend_error() {
    let error = ElfLoadError::Zero {
        address: 0x10_0004,
        error: BackendRefused,
    };
    assert_eq!(
        error.to_string(),
        "could not zero guest memory at 0x100004",
        "a zeroing failure should name the guest physical address in hex"
    );
    assert!(
        error.source().is_some(),
        "a zeroing failure should expose the backend error as its source"
    );
}
