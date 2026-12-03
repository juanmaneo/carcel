#![no_std]

//! Small single-application kernel core for a future Firecracker/KVM or Xen guest.
//!
//! This crate is the policy- and device-independent kernel core. Boot protocol
//! parsing, architecture entry code, interrupt handling, allocators, and concrete
//! hypervisor/device drivers belong in platform crates and are not implemented here.

pub mod abi;
pub mod elf;
pub mod resource;

pub use abi::{ExitStatus, GUEST_ABI_VERSION, GuestAbi};
pub use elf::{
    ElfError, ElfImage, ElfLoadError, GuestMemory, LoadSegment, LoadSegments, SegmentFlags,
};
pub use resource::{FRAME_SIZE, FrameGrant, FramePool, FramePoolError, ResourceDomainId};

pub const BOOT_INFO_MAGIC: u64 = 0x4d49_4e49_564d_3031; // "MINIVM01"
pub const BOOT_ABI_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VmmKind {
    /// A KVM microVM exposing a Firecracker-compatible device model.
    FirecrackerKvm,
    /// A Xen guest entered through the PVH boot protocol.
    XenPvh,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegionKind {
    Usable,
    Reserved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryRegion {
    pub start: u64,
    pub length: u64,
    pub kind: RegionKind,
}

/// Validated semantic boot information, not a wire-format boot protocol struct.
/// Platform boot code must translate external boot data into this type first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootInfo<'a> {
    pub magic: u64,
    pub abi_version: u16,
    pub vmm: VmmKind,
    pub memory: &'a [MemoryRegion],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelState {
    Reset,
    Ready,
    Halted,
    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootError {
    InvalidState,
    InvalidMagic,
    UnsupportedAbi,
    EmptyMemoryMap,
    InvalidMemoryRegion,
    OverlappingMemoryRegions,
    NoUsableMemory,
}

/// Failure categories returned when the kernel starts or runs an application.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunError<E> {
    /// The kernel was not ready to run an application.
    InvalidState,
    /// Platform initialization failed.
    Platform(E),
    /// The application failed and platform shutdown succeeded.
    Application(E),
    /// The application succeeded, but platform shutdown failed.
    Shutdown(E),
    /// Both the application and platform shutdown failed; neither error is discarded.
    ApplicationAndShutdown { application: E, shutdown: E },
}

/// Platform-specific lifecycle hooks for a guest ABI implementation.
///
/// The guest-facing services are defined by [`GuestAbi`]. Platform
/// implementations should back them with the appropriate device model (for
/// example virtio-mmio under Firecracker/KVM or Xen PV devices under Xen), never
/// with unrestricted host services.
pub trait Platform: GuestAbi {
    fn initialize(&mut self, boot_info: &BootInfo<'_>) -> Result<(), Self::Error>;
    fn shutdown(&mut self) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy)]
enum KernelPhase<'a> {
    Reset,
    Ready(BootInfo<'a>),
    Halted,
    Faulted,
}

pub struct Kernel<'a> {
    phase: KernelPhase<'a>,
    usable_memory_bytes: u64,
}

impl<'a> Kernel<'a> {
    pub const fn new() -> Self {
        Self {
            phase: KernelPhase::Reset,
            usable_memory_bytes: 0,
        }
    }

    pub const fn state(&self) -> KernelState {
        match self.phase {
            KernelPhase::Reset => KernelState::Reset,
            KernelPhase::Ready(_) => KernelState::Ready,
            KernelPhase::Halted => KernelState::Halted,
            KernelPhase::Faulted => KernelState::Faulted,
        }
    }

    pub const fn usable_memory_bytes(&self) -> u64 {
        self.usable_memory_bytes
    }

    /// Validate `boot_info` and record it as the application's boot information.
    ///
    /// # Errors
    ///
    /// Returns [`BootError::InvalidState`] unless the kernel is in its reset state. Otherwise
    /// returns the first validation error for the magic, ABI version, or memory map, including
    /// [`BootError::NoUsableMemory`] when no region is usable.
    pub fn initialize(&mut self, boot_info: BootInfo<'a>) -> Result<(), BootError> {
        if !matches!(self.phase, KernelPhase::Reset) {
            return Err(BootError::InvalidState);
        }
        let usable_memory_bytes = validate_boot_info(&boot_info)?;
        self.phase = KernelPhase::Ready(boot_info);
        self.usable_memory_bytes = usable_memory_bytes;
        Ok(())
    }

    /// Initializes the platform, runs one application, then requests shutdown.
    /// Any platform or application error puts the kernel into `Faulted` state.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::InvalidState`] unless the kernel is ready, and otherwise the
    /// [`RunError`] variant describing which platform or application step failed.
    pub fn run<P, F>(
        &mut self,
        platform: &mut P,
        application: F,
    ) -> Result<ExitStatus, RunError<P::Error>>
    where
        P: Platform,
        F: FnOnce(&mut P) -> Result<ExitStatus, P::Error>,
    {
        let boot_info = match self.phase {
            KernelPhase::Ready(boot_info) => boot_info,
            _ => return Err(RunError::InvalidState),
        };
        // Faulted is set before any platform call: a run only leaves it through a
        // successful shutdown, so a failed or interrupted run cannot be restarted.
        self.phase = KernelPhase::Faulted;
        if let Err(error) = platform.initialize(&boot_info) {
            return Err(RunError::Platform(error));
        }

        let application_result = application(platform);
        let shutdown_result = platform.shutdown();
        let result = match (application_result, shutdown_result) {
            (Ok(status), Ok(())) => Ok(status),
            (Err(application_error), Ok(())) => Err(RunError::Application(application_error)),
            (Ok(_), Err(shutdown_error)) => Err(RunError::Shutdown(shutdown_error)),
            (Err(application_error), Err(shutdown_error)) => {
                Err(RunError::ApplicationAndShutdown {
                    application: application_error,
                    shutdown: shutdown_error,
                })
            }
        };
        if result.is_ok() {
            self.phase = KernelPhase::Halted;
        }
        result
    }
}

impl Default for Kernel<'_> {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_boot_info(info: &BootInfo<'_>) -> Result<u64, BootError> {
    if info.magic != BOOT_INFO_MAGIC {
        return Err(BootError::InvalidMagic);
    }
    if info.abi_version != BOOT_ABI_VERSION {
        return Err(BootError::UnsupportedAbi);
    }
    if info.memory.is_empty() {
        return Err(BootError::EmptyMemoryMap);
    }

    let mut usable_memory_bytes = 0u64;
    for (index, region) in info.memory.iter().enumerate() {
        if region.length == 0 {
            return Err(BootError::InvalidMemoryRegion);
        }
        let end = region
            .start
            .checked_add(region.length)
            .ok_or(BootError::InvalidMemoryRegion)?;
        for other in &info.memory[index + 1..] {
            if other.length == 0 {
                return Err(BootError::InvalidMemoryRegion);
            }
            let other_end = other
                .start
                .checked_add(other.length)
                .ok_or(BootError::InvalidMemoryRegion)?;
            if region.start < other_end && other.start < end {
                return Err(BootError::OverlappingMemoryRegions);
            }
        }
        if region.kind == RegionKind::Usable {
            // Regions are pairwise disjoint and each ends by u64::MAX, so their lengths sum to at
            // most u64::MAX. The loop checks every pair before this sum is returned.
            usable_memory_bytes = usable_memory_bytes.saturating_add(region.length);
        }
    }
    if usable_memory_bytes == 0 {
        return Err(BootError::NoUsableMemory);
    }
    Ok(usable_memory_bytes)
}
