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
const NOTE_HEADER_SIZE: usize = 12;
const MAX_LOAD_SEGMENTS: usize = MAX_PROGRAM_HEADERS;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const KNOWN_SEGMENT_FLAGS: u32 = PF_R | PF_W | PF_X;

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
    /// The image exceeds the parser's bounded program-header work limit.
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
/// The parser accepts static `ET_EXEC` images with bounded program headers and
/// non-overlapping, non-W+X `PT_LOAD` segments. It recognizes the Xen PVH
/// physical-entry note but does not apply relocations, map memory, or enter guest code.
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
        if image.len() < ELF_HEADER_SIZE {
            return Err(ElfError::TruncatedHeader);
        }
        if image[0..4] != *b"\x7fELF" {
            return Err(ElfError::InvalidMagic);
        }
        if image[4] != ELFCLASS64 {
            return Err(ElfError::UnsupportedClass);
        }
        if image[5] != ELFDATA2LSB {
            return Err(ElfError::UnsupportedEndianness);
        }
        if image[6] != EV_CURRENT || read_u32(image, 20) != 1 {
            return Err(ElfError::UnsupportedVersion);
        }
        if read_u16(image, 16) != ET_EXEC {
            return Err(ElfError::UnsupportedType);
        }
        if read_u16(image, 18) != EM_X86_64 {
            return Err(ElfError::UnsupportedMachine);
        }
        if usize::from(read_u16(image, 52)) != ELF_HEADER_SIZE {
            return Err(ElfError::InvalidHeaderSize);
        }
        if usize::from(read_u16(image, 54)) != PROGRAM_HEADER_SIZE {
            return Err(ElfError::InvalidProgramHeaderSize);
        }

        let program_header_count = usize::from(read_u16(image, 56));
        if program_header_count == 0 {
            return Err(ElfError::NoProgramHeaders);
        }
        if program_header_count > MAX_PROGRAM_HEADERS {
            return Err(ElfError::TooManyProgramHeaders);
        }

        let program_header_start = usize::try_from(read_u64(image, 32))
            .map_err(|_| ElfError::InvalidProgramHeaderTable)?;
        let program_header_length = program_header_count
            .checked_mul(PROGRAM_HEADER_SIZE)
            .ok_or(ElfError::InvalidProgramHeaderTable)?;
        let program_header_end = program_header_start
            .checked_add(program_header_length)
            .ok_or(ElfError::InvalidProgramHeaderTable)?;
        let program_headers = image
            .get(program_header_start..program_header_end)
            .ok_or(ElfError::InvalidProgramHeaderTable)?;

        let entry = read_u64(image, 24);
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        let mut segment_count = 0_usize;
        let mut entry_is_executable = false;
        let mut pvh_entry = None;
        let (headers, _) = program_headers.as_chunks::<PROGRAM_HEADER_SIZE>();
        for (index, header) in headers.iter().enumerate() {
            let header_type = read_u32(header, 0);
            if header_type == PT_INTERP {
                return Err(ElfError::UnsupportedProgramHeader);
            }
            if header_type == PT_NOTE {
                parse_notes(header, image, &mut pvh_entry)?;
                continue;
            }
            if header_type != PT_LOAD {
                continue;
            }

            let segment = parse_load_segment(header, image)?;
            if segment.flags.executable
                && entry
                    .checked_sub(segment.virtual_address)
                    .is_some_and(|offset| offset < segment.memory_size)
            {
                entry_is_executable = true;
            }
            for prior_header in headers.iter().take(index) {
                if read_u32(prior_header, 0) != PT_LOAD {
                    continue;
                }
                // Earlier PT_LOAD headers have already passed full segment validation.
                let prior_physical_address = read_u64(prior_header, 24);
                let prior_virtual_address = read_u64(prior_header, 16);
                let prior_memory_size = read_u64(prior_header, 40);
                if ranges_overlap(
                    segment.physical_address,
                    segment.memory_size,
                    prior_physical_address,
                    prior_memory_size,
                ) || ranges_overlap(
                    segment.virtual_address,
                    segment.memory_size,
                    prior_virtual_address,
                    prior_memory_size,
                ) {
                    return Err(ElfError::OverlappingLoadSegments);
                }
            }
            let slot = segments
                .get_mut(segment_count)
                .ok_or(ElfError::TooManyProgramHeaders)?;
            *slot = Some(segment);
            segment_count = segment_count
                .checked_add(1)
                .ok_or(ElfError::TooManyProgramHeaders)?;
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

fn parse_load_segment<'a>(header: &[u8], image: &'a [u8]) -> Result<LoadSegment<'a>, ElfError> {
    let raw_flags = read_u32(header, 4);
    if raw_flags & !KNOWN_SEGMENT_FLAGS != 0 {
        return Err(ElfError::UnsupportedSegmentFlags);
    }
    if raw_flags & (PF_W | PF_X) == (PF_W | PF_X) {
        return Err(ElfError::WritableExecutableSegment);
    }

    let file_offset = read_u64(header, 8);
    let virtual_address = read_u64(header, 16);
    let physical_address = read_u64(header, 24);
    let file_size = read_u64(header, 32);
    let memory_size = read_u64(header, 40);
    let alignment = read_u64(header, 48);
    let file_start = usize::try_from(file_offset).map_err(|_| ElfError::InvalidLoadSegment)?;
    let file_length = usize::try_from(file_size).map_err(|_| ElfError::InvalidLoadSegment)?;
    let file_end = file_start
        .checked_add(file_length)
        .ok_or(ElfError::InvalidLoadSegment)?;
    let file_data = image
        .get(file_start..file_end)
        .ok_or(ElfError::InvalidLoadSegment)?;
    if virtual_address.checked_add(memory_size).is_none()
        || physical_address.checked_add(memory_size).is_none()
    {
        return Err(ElfError::InvalidLoadSegment);
    }
    if memory_size == 0 {
        return Err(ElfError::InvalidLoadSegment);
    }
    let zero_length = memory_size
        .checked_sub(file_size)
        .ok_or(ElfError::InvalidLoadSegment)?;
    let zero_address = physical_address
        .checked_add(file_size)
        .ok_or(ElfError::InvalidLoadSegment)?;
    if alignment > 1
        && (!alignment.is_power_of_two() || file_offset % alignment != virtual_address % alignment)
    {
        return Err(ElfError::InvalidLoadSegment);
    }

    Ok(LoadSegment {
        physical_address,
        virtual_address,
        memory_size,
        file_size,
        zero_address,
        zero_length,
        flags: SegmentFlags {
            readable: raw_flags & PF_R != 0,
            writable: raw_flags & PF_W != 0,
            executable: raw_flags & PF_X != 0,
        },
        file_data,
    })
}

fn parse_notes(header: &[u8], image: &[u8], pvh_entry: &mut Option<u32>) -> Result<(), ElfError> {
    let start = note_usize(read_u64(header, 8))?;
    let end = start
        .checked_add(note_usize(read_u64(header, 32))?)
        .ok_or(ElfError::InvalidNote)?;
    let mut rest = image.get(start..end).ok_or(ElfError::InvalidNote)?;
    while !rest.is_empty() {
        if rest.iter().all(|byte| *byte == 0) {
            break;
        }
        let (fixed, body) = rest
            .split_first_chunk::<NOTE_HEADER_SIZE>()
            .ok_or(ElfError::InvalidNote)?;
        let name_size = note_usize(u64::from(read_u32(fixed, 0)))?;
        let desc_size = note_usize(u64::from(read_u32(fixed, 4)))?;
        let desc_start = padded_to_four(name_size).ok_or(ElfError::InvalidNote)?;
        let desc_end = padded_to_four(desc_size)
            .and_then(|padded| desc_start.checked_add(padded))
            .ok_or(ElfError::InvalidNote)?;
        // An all-zero tail is padding and was accepted above; a zero header followed by
        // any nonzero byte is malformed.
        if fixed.iter().all(|byte| *byte == 0) {
            return Err(ElfError::InvalidNote);
        }
        if desc_end > body.len() {
            return Err(ElfError::InvalidNote);
        }
        let desc_data_end = desc_start
            .checked_add(desc_size)
            .ok_or(ElfError::InvalidNote)?;
        let name = body.get(..name_size).ok_or(ElfError::InvalidNote)?;
        let desc = body
            .get(desc_start..desc_data_end)
            .ok_or(ElfError::InvalidNote)?;
        if name == XEN_NOTE_OWNER && read_u32(fixed, 8) == XEN_ELFNOTE_PHYS32_ENTRY {
            if desc.len() != 4 || pvh_entry.is_some() {
                return Err(ElfError::InvalidNote);
            }
            *pvh_entry = Some(read_u32(desc, 0));
        }
        rest = body.get(desc_end..).ok_or(ElfError::InvalidNote)?;
    }
    Ok(())
}

fn note_usize(value: u64) -> Result<usize, ElfError> {
    usize::try_from(value).map_err(|_| ElfError::InvalidNote)
}

fn padded_to_four(size: usize) -> Option<usize> {
    size.checked_add(3).map(|padded| padded & !3)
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

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}
