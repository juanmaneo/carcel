use minivm::{ElfError, ElfImage};

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const PROGRAM_HEADER_OFFSET: usize = ELF_HEADER_SIZE;
const LOAD_HEADER_OFFSET: usize = PROGRAM_HEADER_OFFSET;
const NOTE_HEADER_OFFSET: usize = PROGRAM_HEADER_OFFSET + PROGRAM_HEADER_SIZE;
const PAYLOAD_OFFSET: usize = PROGRAM_HEADER_OFFSET + 2 * PROGRAM_HEADER_SIZE;

fn valid_elf() -> Vec<u8> {
    let mut bytes = vec![0; PAYLOAD_OFFSET + 4];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 2);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0x400000);
    put_u64(&mut bytes, 32, PROGRAM_HEADER_OFFSET as u64);
    put_u16(&mut bytes, 52, ELF_HEADER_SIZE as u16);
    put_u16(&mut bytes, 54, PROGRAM_HEADER_SIZE as u16);
    put_u16(&mut bytes, 56, 2);

    put_u32(&mut bytes, LOAD_HEADER_OFFSET, 1);
    put_u32(&mut bytes, LOAD_HEADER_OFFSET + 4, 5);
    put_u64(&mut bytes, LOAD_HEADER_OFFSET + 8, PAYLOAD_OFFSET as u64);
    put_u64(&mut bytes, LOAD_HEADER_OFFSET + 16, 0x400000);
    put_u64(&mut bytes, LOAD_HEADER_OFFSET + 24, 0x100000);
    put_u64(&mut bytes, LOAD_HEADER_OFFSET + 32, 4);
    put_u64(&mut bytes, LOAD_HEADER_OFFSET + 40, 8);
    put_u64(&mut bytes, LOAD_HEADER_OFFSET + 48, 8);

    put_u32(&mut bytes, NOTE_HEADER_OFFSET, 4);
    bytes[PAYLOAD_OFFSET..].copy_from_slice(b"code");
    bytes
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn assert_elf_error(bytes: Vec<u8>, expected: ElfError, message: &str) {
    assert_eq!(ElfImage::parse(&bytes), Err(expected), "{message}");
}

#[test]
fn parses_load_segments_and_exposes_their_file_bytes() {
    let bytes = valid_elf();
    let image = ElfImage::parse(&bytes).expect("the valid ELF64 image should parse");

    assert_eq!(image.entry(), 0x400000, "the ELF entry should be retained");
    let segments: Vec<_> = image.segments().collect();
    assert_eq!(
        segments.len(),
        1,
        "non-load program headers should be skipped"
    );
    assert_eq!(segments[0].physical_address(), 0x100000);
    assert_eq!(segments[0].virtual_address(), 0x400000);
    assert_eq!(segments[0].file_size(), 4);
    assert_eq!(segments[0].memory_size(), 8);
    assert!(segments[0].flags().readable());
    assert!(!segments[0].flags().writable());
    assert!(segments[0].flags().executable());
    assert_eq!(segments[0].file_data(), b"code");
}

#[test]
fn rejects_a_truncated_elf_header() {
    assert_elf_error(
        vec![0; ELF_HEADER_SIZE - 1],
        ElfError::TruncatedHeader,
        "a truncated ELF header should be rejected",
    );
}

#[test]
fn rejects_an_invalid_elf_magic() {
    let mut bytes = valid_elf();
    bytes[0] = 0;
    assert_elf_error(
        bytes,
        ElfError::InvalidMagic,
        "an invalid ELF magic should be rejected",
    );
}

#[test]
fn rejects_unsupported_elf_class_and_byte_order() {
    let mut class_bytes = valid_elf();
    class_bytes[4] = 1;
    assert_elf_error(
        class_bytes,
        ElfError::UnsupportedClass,
        "ELF32 images should be rejected",
    );

    let mut endian_bytes = valid_elf();
    endian_bytes[5] = 2;
    assert_elf_error(
        endian_bytes,
        ElfError::UnsupportedEndianness,
        "big-endian images should be rejected",
    );
}

#[test]
fn rejects_unsupported_elf_versions() {
    let mut ident_bytes = valid_elf();
    ident_bytes[6] = 2;
    assert_elf_error(
        ident_bytes,
        ElfError::UnsupportedVersion,
        "an unsupported ELF identification version should be rejected",
    );

    let mut header_bytes = valid_elf();
    put_u32(&mut header_bytes, 20, 2);
    assert_elf_error(
        header_bytes,
        ElfError::UnsupportedVersion,
        "an unsupported ELF header version should be rejected",
    );
}

#[test]
fn rejects_non_executable_or_non_x86_64_elf_files() {
    let mut file_type_bytes = valid_elf();
    put_u16(&mut file_type_bytes, 16, 3);
    assert_elf_error(
        file_type_bytes,
        ElfError::UnsupportedType,
        "shared objects should be rejected by this executable loader",
    );

    let mut machine_bytes = valid_elf();
    put_u16(&mut machine_bytes, 18, 3);
    assert_elf_error(
        machine_bytes,
        ElfError::UnsupportedMachine,
        "non-x86_64 images should be rejected",
    );
}

#[test]
fn rejects_incompatible_header_sizes() {
    let mut header_bytes = valid_elf();
    put_u16(&mut header_bytes, 52, 63);
    assert_elf_error(
        header_bytes,
        ElfError::InvalidHeaderSize,
        "a nonstandard ELF64 header size should be rejected",
    );

    let mut program_header_bytes = valid_elf();
    put_u16(&mut program_header_bytes, 54, 55);
    assert_elf_error(
        program_header_bytes,
        ElfError::InvalidProgramHeaderSize,
        "a nonstandard program header size should be rejected",
    );
}

#[test]
fn rejects_missing_or_unbounded_program_header_tables() {
    let mut empty_table_bytes = valid_elf();
    put_u16(&mut empty_table_bytes, 56, 0);
    assert_elf_error(
        empty_table_bytes,
        ElfError::NoProgramHeaders,
        "an executable without program headers should be rejected",
    );

    let mut overflowing_table_bytes = valid_elf();
    put_u64(&mut overflowing_table_bytes, 32, u64::MAX);
    put_u16(&mut overflowing_table_bytes, 56, 2);
    assert_elf_error(
        overflowing_table_bytes,
        ElfError::InvalidProgramHeaderTable,
        "a program header table offset that overflows should be rejected",
    );

    let mut table_outside_image = valid_elf();
    put_u64(&mut table_outside_image, 32, u64::MAX - 100);
    assert_elf_error(
        table_outside_image,
        ElfError::InvalidProgramHeaderTable,
        "a program header table beyond the supplied image should be rejected",
    );

    let mut multiplication_overflow_bytes = valid_elf();
    put_u16(&mut multiplication_overflow_bytes, 56, u16::MAX);
    assert_elf_error(
        multiplication_overflow_bytes,
        ElfError::TooManyProgramHeaders,
        "program-header work should be rejected before its size is calculated",
    );

    let mut truncated_table_bytes = valid_elf();
    put_u64(
        &mut truncated_table_bytes,
        32,
        (ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE) as u64,
    );
    put_u16(&mut truncated_table_bytes, 56, 2);
    assert_elf_error(
        truncated_table_bytes,
        ElfError::InvalidProgramHeaderTable,
        "a truncated program header table should be rejected",
    );
}

#[test]
fn rejects_excessive_program_header_counts() {
    let mut bytes = valid_elf();
    put_u16(&mut bytes, 56, 1025);
    assert_elf_error(
        bytes,
        ElfError::TooManyProgramHeaders,
        "the parser should bound program header work",
    );
}

#[test]
fn rejects_images_without_loadable_segments() {
    let mut bytes = valid_elf();
    put_u32(&mut bytes, LOAD_HEADER_OFFSET, 4);
    assert_elf_error(
        bytes,
        ElfError::NoLoadSegments,
        "an image without PT_LOAD segments should be rejected",
    );
}

#[test]
fn rejects_invalid_segment_flags_and_writable_executable_segments() {
    let mut unknown_flags = valid_elf();
    put_u32(&mut unknown_flags, LOAD_HEADER_OFFSET + 4, 8);
    assert_elf_error(
        unknown_flags,
        ElfError::UnsupportedSegmentFlags,
        "unknown segment permission flags should be rejected",
    );

    let mut writable_executable = valid_elf();
    put_u32(&mut writable_executable, LOAD_HEADER_OFFSET + 4, 7);
    assert_elf_error(
        writable_executable,
        ElfError::WritableExecutableSegment,
        "writable executable segments should be rejected",
    );
}

#[test]
fn rejects_invalid_load_segment_ranges_and_sizes() {
    let mut file_larger_than_memory = valid_elf();
    put_u64(&mut file_larger_than_memory, LOAD_HEADER_OFFSET + 32, 9);
    assert_elf_error(
        file_larger_than_memory,
        ElfError::InvalidLoadSegment,
        "a file image larger than its memory segment should be rejected",
    );

    let mut empty_memory = valid_elf();
    put_u64(&mut empty_memory, LOAD_HEADER_OFFSET + 40, 0);
    assert_elf_error(
        empty_memory,
        ElfError::InvalidLoadSegment,
        "an empty load segment should be rejected",
    );

    let mut truncated_file_data = valid_elf();
    put_u64(&mut truncated_file_data, LOAD_HEADER_OFFSET + 8, u64::MAX);
    assert_elf_error(
        truncated_file_data,
        ElfError::InvalidLoadSegment,
        "file data outside the image should be rejected",
    );

    let mut virtual_overflow = valid_elf();
    put_u64(&mut virtual_overflow, LOAD_HEADER_OFFSET + 16, u64::MAX - 3);
    assert_elf_error(
        virtual_overflow,
        ElfError::InvalidLoadSegment,
        "a virtual memory range that overflows should be rejected",
    );

    let mut file_range_overflow = valid_elf();
    put_u64(
        &mut file_range_overflow,
        LOAD_HEADER_OFFSET + 8,
        u64::MAX - 1,
    );
    put_u64(&mut file_range_overflow, LOAD_HEADER_OFFSET + 32, 8);
    assert_elf_error(
        file_range_overflow,
        ElfError::InvalidLoadSegment,
        "an overflowing file-backed segment range should be rejected",
    );

    let mut physical_overflow = valid_elf();
    put_u64(
        &mut physical_overflow,
        LOAD_HEADER_OFFSET + 24,
        u64::MAX - 3,
    );
    assert_elf_error(
        physical_overflow,
        ElfError::InvalidLoadSegment,
        "a physical memory range that overflows should be rejected",
    );
}

#[test]
fn rejects_invalid_segment_alignment() {
    let mut non_power_of_two = valid_elf();
    put_u64(&mut non_power_of_two, LOAD_HEADER_OFFSET + 48, 3);
    assert_elf_error(
        non_power_of_two,
        ElfError::InvalidLoadSegment,
        "a non-power-of-two segment alignment should be rejected",
    );

    let mut incongruent = valid_elf();
    put_u64(
        &mut incongruent,
        LOAD_HEADER_OFFSET + 8,
        (PAYLOAD_OFFSET + 1) as u64,
    );
    put_u64(&mut incongruent, LOAD_HEADER_OFFSET + 48, 16);
    assert_elf_error(
        incongruent,
        ElfError::InvalidLoadSegment,
        "incongruent segment addresses and offsets should be rejected",
    );
}

#[test]
fn rejects_overlapping_load_segments() {
    let mut bytes = valid_elf();
    put_u16(&mut bytes, 56, 3);
    bytes.resize(PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE + 4, 0);
    put_u32(&mut bytes, NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE, 1);
    put_u32(&mut bytes, NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 4, 4);
    put_u64(
        &mut bytes,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 8,
        (PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE) as u64,
    );
    put_u64(
        &mut bytes,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 16,
        0x400100,
    );
    put_u64(
        &mut bytes,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 24,
        0x100004,
    );
    put_u64(&mut bytes, NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 32, 4);
    put_u64(&mut bytes, NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 40, 8);
    put_u64(&mut bytes, NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 48, 4);

    assert_elf_error(
        bytes,
        ElfError::OverlappingLoadSegments,
        "overlapping physical load ranges should be rejected",
    );

    let mut virtual_overlap = valid_elf();
    put_u16(&mut virtual_overlap, 56, 3);
    virtual_overlap.resize(PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE + 4, 0);
    put_u32(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE,
        1,
    );
    put_u32(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 4,
        4,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 8,
        (PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE) as u64,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 16,
        0x400004,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 24,
        0x200000,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 32,
        4,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 40,
        8,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 48,
        4,
    );
    assert_elf_error(
        virtual_overlap,
        ElfError::OverlappingLoadSegments,
        "overlapping virtual load ranges should be rejected",
    );

    let mut adjacent = valid_elf();
    put_u16(&mut adjacent, 56, 3);
    adjacent.resize(PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE + 4, 0);
    put_u32(&mut adjacent, NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE, 1);
    put_u32(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 4,
        4,
    );
    put_u64(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 8,
        (PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE) as u64,
    );
    put_u64(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 16,
        0x400008,
    );
    put_u64(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 24,
        0x100008,
    );
    put_u64(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 32,
        4,
    );
    put_u64(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 40,
        8,
    );
    put_u64(
        &mut adjacent,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 48,
        4,
    );
    let adjacent_image = ElfImage::parse(&adjacent)
        .expect("adjacent virtual and physical segments should be accepted");
    assert_eq!(
        adjacent_image.segments().count(),
        2,
        "each adjacent load segment should be retained"
    );

    let mut virtual_overlap = valid_elf();
    put_u16(&mut virtual_overlap, 56, 3);
    virtual_overlap.resize(PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE + 4, 0);
    put_u32(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE,
        1,
    );
    put_u32(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 4,
        4,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 8,
        (PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE) as u64,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 16,
        0x400004,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 24,
        0x200000,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 32,
        4,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 40,
        8,
    );
    put_u64(
        &mut virtual_overlap,
        NOTE_HEADER_OFFSET + PROGRAM_HEADER_SIZE + 48,
        4,
    );
    assert_elf_error(
        virtual_overlap,
        ElfError::OverlappingLoadSegments,
        "overlapping virtual load ranges should be rejected",
    );
}

#[test]
fn accepts_uninterpreted_dynamic_metadata_and_rejects_interpreters() {
    let mut dynamic_metadata = valid_elf();
    put_u32(&mut dynamic_metadata, NOTE_HEADER_OFFSET, 2);
    let image = ElfImage::parse(&dynamic_metadata)
        .expect("uninterpreted PT_DYNAMIC metadata should not reject a static executable");
    assert_eq!(
        image.entry(),
        0x400000,
        "the executable entry should be retained"
    );

    let mut interpreter = valid_elf();
    put_u16(&mut interpreter, 56, 3);
    interpreter.resize(PROGRAM_HEADER_OFFSET + 3 * PROGRAM_HEADER_SIZE, 0);
    put_u32(&mut interpreter, NOTE_HEADER_OFFSET, 3);
    assert_elf_error(
        interpreter,
        ElfError::UnsupportedProgramHeader,
        "PT_INTERP requires a dynamic loader and should be rejected",
    );
}

#[test]
fn requires_entry_point_to_be_inside_an_executable_segment() {
    let mut non_executable = valid_elf();
    put_u32(&mut non_executable, LOAD_HEADER_OFFSET + 4, 4);
    assert_elf_error(
        non_executable,
        ElfError::EntryNotExecutable,
        "an entry point in a non-executable segment should be rejected",
    );

    let mut outside_segment = valid_elf();
    put_u64(&mut outside_segment, 24, 0x500000);
    assert_elf_error(
        outside_segment,
        ElfError::EntryNotExecutable,
        "an entry point outside all executable segments should be rejected",
    );
}
