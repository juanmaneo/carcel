//! Bounded ELF64 executable validation for the x86_64 MiniVM target.
//!
//! Parsing this format does not load a guest or establish isolation. The VMM must still
//! map each validated segment with the returned permissions and start the guest safely.

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const MAX_PROGRAM_HEADERS: usize = 1024;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const XEN_NOTE_OWNER: &[u8] = b"Xen\0";
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;

// Validated segments are stored in a fixed array. This bound is below MAX_PROGRAM_HEADERS so
// that exceeding it is a reachable error rather than an arm the header limit makes impossible.
const MAX_LOAD_SEGMENTS: usize = 16;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const KNOWN_SEGMENT_FLAGS: u32 = PF_R | PF_W | PF_X;

// Every file offset and size is converted with `to_usize`, which is lossless only when usize is
// 64 bits wide.
const _: () = assert!(usize::BITS == 64);

/// Reasons an ELF image is rejected before it can be considered for loading.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ElfError {
    /// The image is shorter than its fixed-size ELF64 header.
    #[error("ELF image is shorter than its 64-byte header")]
    TruncatedHeader,
    /// The ELF identification bytes are invalid.
    #[error("ELF magic bytes are invalid")]
    InvalidMagic,
    /// The image is not ELF64.
    #[error("ELF image is not ELF64")]
    UnsupportedClass,
    /// The image is not little-endian.
    #[error("ELF image is not little-endian")]
    UnsupportedEndianness,
    /// The ELF identification or main header version is unsupported.
    #[error("ELF identification or header version is unsupported")]
    UnsupportedVersion,
    /// Only static executable ELF files are supported.
    #[error("ELF image is not a static executable (ET_EXEC)")]
    UnsupportedType,
    /// Only x86_64 images are supported by this loader.
    #[error("ELF image is not x86_64")]
    UnsupportedMachine,
    /// The ELF header size does not match ELF64.
    #[error("ELF header size is not 64 bytes")]
    InvalidHeaderSize,
    /// The program header size does not match ELF64.
    #[error("ELF program header size is not 56 bytes")]
    InvalidProgramHeaderSize,
    /// The program header table is missing, overflows, or lies outside the image.
    #[error("ELF program header table is missing, overflows, or lies outside the image")]
    InvalidProgramHeaderTable,
    /// The image has no program headers.
    #[error("ELF image has no program headers")]
    NoProgramHeaders,
    /// The image has more program headers than the parser accepts, or more than 16 loadable
    /// segments.
    #[error("ELF image exceeds the program header limit")]
    TooManyProgramHeaders,
    /// The image requests an interpreter, which this loader does not provide.
    #[error("ELF image requests an interpreter, which is not supported")]
    UnsupportedProgramHeader,

    /// A `PT_NOTE` segment is out of bounds or holds a malformed or duplicate Xen PVH note.
    #[error("ELF PT_NOTE segment is malformed or holds a duplicate Xen PVH note")]
    InvalidNote,
    /// The image has no loadable segments.
    #[error("ELF image has no loadable segments")]
    NoLoadSegments,
    /// A load segment has an invalid range, size, or alignment.
    #[error("ELF load segment has an invalid range, size, or alignment")]
    InvalidLoadSegment,
    /// A load segment requests flags outside ELF read/write/execute permissions.
    #[error("ELF load segment requests flags outside read, write, and execute")]
    UnsupportedSegmentFlags,
    /// A load segment requests writable and executable access simultaneously.
    #[error("ELF load segment is both writable and executable")]
    WritableExecutableSegment,
    /// Load segments overlap in physical or virtual address space.
    #[error("ELF load segments overlap")]
    OverlappingLoadSegments,
    /// The entry point is not inside an executable load segment.
    #[error("ELF entry point is not inside an executable load segment")]
    EntryNotExecutable,
}

/// Failure returned while copying a validated ELF image into guest physical memory.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ElfLoadError<E> {
    /// The memory backend rejected the segment's file-backed bytes.
    #[error("could not write guest memory at {address:#x}")]
    Write {
        address: u64,
        #[source]
        error: E,
    },
    /// The memory backend rejected zero-initialization of a segment's trailing bytes.
    #[error("could not zero guest memory at {address:#x}")]
    Zero {
        address: u64,
        #[source]
        error: E,
    },
}

/// Bounded physical-memory operations used by [`ElfImage::load_into`].
pub trait GuestMemory {
    /// Error returned by the platform memory implementation. It must be a [`core::error::Error`]
    /// so that [`ElfLoadError`] can expose it as its source.
    type Error: core::error::Error + 'static;

    /// Copy bytes into guest physical memory at `address`.
    ///
    /// # Errors
    ///
    /// Returns the backend error when the requested address range cannot be written.
    fn write_physical(&mut self, address: u64, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Initialize a guest physical memory range to zero.
    ///
    /// # Errors
    ///
    /// Returns the backend error when the requested address range cannot be initialized.
    fn zero_physical(&mut self, address: u64, length: u64) -> Result<(), Self::Error>;
}

/// A validated ELF64 x86_64 executable image.
///
/// The parser accepts static `ET_EXEC` images with at most 1024 program headers and at most 16
/// `PT_LOAD` segments. Loadable segments must not overlap and must not be both writable and
/// executable. The parser recognizes the Xen PVH physical-entry note but does not apply
/// relocations, map memory, or enter guest code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ElfImage<'a> {
    entry: u64,
    pvh_entry: Option<u32>,
    segments: [Option<LoadSegment<'a>>; MAX_LOAD_SEGMENTS],
    segment_count: usize,
}

impl<'a> ElfImage<'a> {
    /// Validate an ELF64 little-endian x86_64 static executable image.
    ///
    /// # Errors
    ///
    /// Returns the corresponding [`ElfError`] when the header or any load segment
    /// is unsupported, malformed, out of bounds, overlapping, or unsafe to map.
    pub fn parse(image: &'a [u8]) -> Result<Self, ElfError> {
        let mut elf_header = Reader::new(image, ElfError::TruncatedHeader);
        let magic = elf_header.take_array::<4>()?;
        let class = elf_header.read_u8()?;
        let data = elf_header.read_u8()?;
        let ident_version = elf_header.read_u8()?;
        // The OS ABI byte and identification padding are not checked.
        elf_header.take(9)?;
        let file_type = elf_header.read_u16()?;
        let machine = elf_header.read_u16()?;
        let version = elf_header.read_u32()?;
        let entry = elf_header.read_u64()?;
        let program_header_offset = elf_header.read_u64()?;
        // e_shoff and e_flags are not used.
        elf_header.take(12)?;
        let header_size = elf_header.read_u16()?;
        let program_header_size = elf_header.read_u16()?;
        let program_header_count = usize::from(elf_header.read_u16()?);
        // The section header fields are not used.
        elf_header.take(6)?;

        if magic != *b"\x7fELF" {
            return Err(ElfError::InvalidMagic);
        }
        if class != ELFCLASS64 {
            return Err(ElfError::UnsupportedClass);
        }
        if data != ELFDATA2LSB {
            return Err(ElfError::UnsupportedEndianness);
        }
        if ident_version != EV_CURRENT || version != 1 {
            return Err(ElfError::UnsupportedVersion);
        }
        if file_type != ET_EXEC {
            return Err(ElfError::UnsupportedType);
        }
        if machine != EM_X86_64 {
            return Err(ElfError::UnsupportedMachine);
        }
        if usize::from(header_size) != ELF_HEADER_SIZE {
            return Err(ElfError::InvalidHeaderSize);
        }
        if usize::from(program_header_size) != PROGRAM_HEADER_SIZE {
            return Err(ElfError::InvalidProgramHeaderSize);
        }
        if program_header_count == 0 {
            return Err(ElfError::NoProgramHeaders);
        }
        if program_header_count > MAX_PROGRAM_HEADERS {
            return Err(ElfError::TooManyProgramHeaders);
        }

        // The table is read one header at a time, so a table that runs past the image fails at
        // the first header that does not fit.
        let program_headers = image
            .get(to_usize(program_header_offset)..)
            .ok_or(ElfError::InvalidProgramHeaderTable)?;
        let mut table = Reader::new(program_headers, ElfError::InvalidProgramHeaderTable);

        let mut segments: [Option<LoadSegment<'a>>; MAX_LOAD_SEGMENTS] = [None; MAX_LOAD_SEGMENTS];
        let mut segment_count = 0_usize;
        let mut entry_is_executable = false;
        let mut pvh_entry = None;
        for _ in 0..program_header_count {
            let program_header = ProgramHeader::read(&mut table)?;
            if program_header.kind == PT_INTERP {
                return Err(ElfError::UnsupportedProgramHeader);
            }
            if program_header.kind == PT_NOTE {
                parse_notes(&program_header, image, &mut pvh_entry)?;
                continue;
            }
            if program_header.kind != PT_LOAD {
                continue;
            }

            let segment = parse_load_segment(&program_header, image)?;
            if segment.flags.executable
                && entry
                    .checked_sub(segment.virtual_address)
                    .is_some_and(|offset| offset < segment.memory_size)
            {
                entry_is_executable = true;
            }
            if segments.iter().flatten().any(|prior| {
                ranges_overlap(
                    segment.physical_address,
                    segment.memory_size,
                    prior.physical_address,
                    prior.memory_size,
                ) || ranges_overlap(
                    segment.virtual_address,
                    segment.memory_size,
                    prior.virtual_address,
                    prior.memory_size,
                )
            }) {
                return Err(ElfError::OverlappingLoadSegments);
            }
            let slot = segments
                .get_mut(segment_count)
                .ok_or(ElfError::TooManyProgramHeaders)?;
            *slot = Some(segment);
            segment_count += 1;
        }

        if segment_count == 0 {
            return Err(ElfError::NoLoadSegments);
        }
        if !entry_is_executable {
            return Err(ElfError::EntryNotExecutable);
        }

        Ok(Self {
            entry,
            pvh_entry,
            segments,
            segment_count,
        })
    }

    /// Return the ELF entry address.
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    /// Return the 32-bit protected-mode entry from the `XEN_ELFNOTE_PHYS32_ENTRY` note.
    ///
    /// `Some` marks an image that declares the Xen PVH boot ABI; it is a declaration, not proof
    /// that a backend can boot it.
    pub const fn pvh_entry(&self) -> Option<u32> {
        self.pvh_entry
    }

    /// Iterate over the validated loadable program segments.
    pub fn segments(&self) -> LoadSegments<'a, '_> {
        LoadSegments {
            segments: &self.segments[..self.segment_count],
        }
    }

    /// Copy file-backed bytes and zero-fill each validated segment in guest physical memory.
    ///
    /// This performs writes in segment order and is not transactional: if the backend rejects
    /// an operation, earlier segment writes remain in place. It does not create mappings or
    /// transfer control to the entry point.
    ///
    /// # Errors
    ///
    /// Returns [`ElfLoadError::Write`] or [`ElfLoadError::Zero`] with the failing guest
    /// physical address and the backend's original error.
    pub fn load_into<M: GuestMemory>(&self, memory: &mut M) -> Result<(), ElfLoadError<M::Error>> {
        for segment in self.segments() {
            let address = segment.physical_address();
            memory
                .write_physical(address, segment.file_data())
                .map_err(|error| ElfLoadError::Write { address, error })?;

            if segment.zero_length > 0 {
                let zero_address = segment.zero_address;
                memory
                    .zero_physical(zero_address, segment.zero_length)
                    .map_err(|error| ElfLoadError::Zero {
                        address: zero_address,
                        error,
                    })?;
            }
        }
        Ok(())
    }
}

/// ELF permissions requested by a validated load segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentFlags {
    readable: bool,
    writable: bool,
    executable: bool,
}

impl SegmentFlags {
    /// Return whether the segment may be read.
    pub const fn readable(self) -> bool {
        self.readable
    }

    /// Return whether the segment may be written.
    pub const fn writable(self) -> bool {
        self.writable
    }

    /// Return whether the segment may be executed.
    pub const fn executable(self) -> bool {
        self.executable
    }
}

/// A validated loadable segment of an ELF image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadSegment<'a> {
    physical_address: u64,
    virtual_address: u64,
    memory_size: u64,
    file_size: u64,
    zero_address: u64,
    zero_length: u64,
    flags: SegmentFlags,
    file_data: &'a [u8],
}

impl<'a> LoadSegment<'a> {
    /// Return the guest physical address requested by the ELF program header.
    pub const fn physical_address(self) -> u64 {
        self.physical_address
    }

    /// Return the guest virtual address requested by the ELF program header.
    pub const fn virtual_address(self) -> u64 {
        self.virtual_address
    }

    /// Return the number of bytes to initialize from the ELF file.
    pub const fn file_size(self) -> u64 {
        self.file_size
    }

    /// Return the total memory size, including zero-initialized trailing bytes.
    pub const fn memory_size(self) -> u64 {
        self.memory_size
    }

    /// Return the validated permissions for this segment.
    pub const fn flags(self) -> SegmentFlags {
        self.flags
    }

    /// Return the file-backed bytes for this segment.
    pub const fn file_data(self) -> &'a [u8] {
        self.file_data
    }
}

/// Iterator over a validated ELF image's loadable segments.
pub struct LoadSegments<'image, 'segments> {
    segments: &'segments [Option<LoadSegment<'image>>],
}

impl<'image, 'segments> Iterator for LoadSegments<'image, 'segments> {
    type Item = LoadSegment<'image>;

    fn next(&mut self) -> Option<Self::Item> {
        let (segment, remaining) = self.segments.split_first()?;
        self.segments = remaining;
        *segment
    }
}

/// Bounds-checked cursor over ELF bytes. Each read consumes exactly the bytes it returns or
/// fails with `truncated`, so no offset can index past the end of the image.
struct Reader<'a> {
    bytes: &'a [u8],
    truncated: ElfError,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], truncated: ElfError) -> Self {
        Self { bytes, truncated }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ElfError> {
        let (taken, rest) = self.bytes.split_at_checked(len).ok_or(self.truncated)?;
        self.bytes = rest;
        Ok(taken)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], ElfError> {
        let (taken, rest) = self.bytes.split_first_chunk::<N>().ok_or(self.truncated)?;
        self.bytes = rest;
        Ok(*taken)
    }

    fn read_u8(&mut self) -> Result<u8, ElfError> {
        let [byte] = self.take_array::<1>()?;
        Ok(byte)
    }

    fn read_u16(&mut self) -> Result<u16, ElfError> {
        Ok(u16::from_le_bytes(self.take_array()?))
    }

    fn read_u32(&mut self) -> Result<u32, ElfError> {
        Ok(u32::from_le_bytes(self.take_array()?))
    }

    fn read_u64(&mut self) -> Result<u64, ElfError> {
        Ok(u64::from_le_bytes(self.take_array()?))
    }
}

/// The fields of one ELF64 program header that this loader uses.
struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    virtual_address: u64,
    physical_address: u64,
    file_size: u64,
    memory_size: u64,
    alignment: u64,
}

impl ProgramHeader {
    fn read(table: &mut Reader<'_>) -> Result<Self, ElfError> {
        Ok(Self {
            kind: table.read_u32()?,
            flags: table.read_u32()?,
            offset: table.read_u64()?,
            virtual_address: table.read_u64()?,
            physical_address: table.read_u64()?,
            file_size: table.read_u64()?,
            memory_size: table.read_u64()?,
            alignment: table.read_u64()?,
        })
    }
}

fn parse_load_segment<'a>(
    header: &ProgramHeader,
    image: &'a [u8],
) -> Result<LoadSegment<'a>, ElfError> {
    if header.flags & !KNOWN_SEGMENT_FLAGS != 0 {
        return Err(ElfError::UnsupportedSegmentFlags);
    }
    if header.flags & (PF_W | PF_X) == (PF_W | PF_X) {
        return Err(ElfError::WritableExecutableSegment);
    }

    let file_start = to_usize(header.offset);
    let file_length = to_usize(header.file_size);
    let file_end = file_start
        .checked_add(file_length)
        .ok_or(ElfError::InvalidLoadSegment)?;
    let file_data = image
        .get(file_start..file_end)
        .ok_or(ElfError::InvalidLoadSegment)?;
    if header
        .virtual_address
        .checked_add(header.memory_size)
        .is_none()
        || header
            .physical_address
            .checked_add(header.memory_size)
            .is_none()
    {
        return Err(ElfError::InvalidLoadSegment);
    }
    if header.memory_size == 0 {
        return Err(ElfError::InvalidLoadSegment);
    }
    let zero_length = header
        .memory_size
        .checked_sub(header.file_size)
        .ok_or(ElfError::InvalidLoadSegment)?;
    // file_size <= memory_size and physical_address + memory_size both passed the checks above,
    // so this sum is in range and saturation is never reached.
    let zero_address = header.physical_address.saturating_add(header.file_size);
    if header.alignment > 1
        && (!header.alignment.is_power_of_two()
            || header.offset % header.alignment != header.virtual_address % header.alignment)
    {
        return Err(ElfError::InvalidLoadSegment);
    }

    Ok(LoadSegment {
        physical_address: header.physical_address,
        virtual_address: header.virtual_address,
        memory_size: header.memory_size,
        file_size: header.file_size,
        zero_address,
        zero_length,
        flags: SegmentFlags {
            readable: header.flags & PF_R != 0,
            writable: header.flags & PF_W != 0,
            executable: header.flags & PF_X != 0,
        },
        file_data,
    })
}

fn parse_notes(
    header: &ProgramHeader,
    image: &[u8],
    pvh_entry: &mut Option<u32>,
) -> Result<(), ElfError> {
    let start = to_usize(header.offset);
    let end = start
        .checked_add(to_usize(header.file_size))
        .ok_or(ElfError::InvalidNote)?;
    let segment = image.get(start..end).ok_or(ElfError::InvalidNote)?;
    let mut notes = Reader::new(segment, ElfError::InvalidNote);
    while notes.bytes.iter().any(|byte| *byte != 0) {
        let name_size = notes.read_u32()?;
        let desc_size = notes.read_u32()?;
        let note_type = notes.read_u32()?;
        // An all-zero tail is padding and is accepted by the loop condition. A zero note header
        // followed by any nonzero byte is malformed.
        if name_size == 0 && desc_size == 0 && note_type == 0 {
            return Err(ElfError::InvalidNote);
        }
        let name_length = to_usize(u64::from(name_size));
        let desc_length = to_usize(u64::from(desc_size));
        let name = notes.take(name_length)?;
        notes.take(padding_to_four(name_length))?;
        let desc = notes.take(desc_length)?;
        notes.take(padding_to_four(desc_length))?;
        if name == XEN_NOTE_OWNER && note_type == XEN_ELFNOTE_PHYS32_ENTRY {
            let &[b0, b1, b2, b3] = desc else {
                return Err(ElfError::InvalidNote);
            };
            if pvh_entry.is_some() {
                return Err(ElfError::InvalidNote);
            }
            *pvh_entry = Some(u32::from_le_bytes([b0, b1, b2, b3]));
        }
    }
    Ok(())
}

/// Number of zero bytes that pad `len` up to the next multiple of four.
const fn padding_to_four(len: usize) -> usize {
    (4 - len % 4) % 4
}

fn ranges_overlap(
    first_start: u64,
    first_length: u64,
    second_start: u64,
    second_length: u64,
) -> bool {
    if first_start <= second_start {
        second_start - first_start < first_length
    } else {
        first_start - second_start < second_length
    }
}

/// Convert a 64-bit ELF offset or size to `usize`.
///
/// The conversion is lossless because the compile-time assertion above restricts this crate to
/// 64-bit targets, where `usize` and `u64` have the same width.
const fn to_usize(value: u64) -> usize {
    value as usize
}
