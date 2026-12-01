#![no_std]
#![forbid(unsafe_code)]

//! Small single-application kernel core for a future Firecracker/KVM or Xen guest.
//!
//! This crate is the policy- and device-independent kernel core. Boot protocol
//! parsing, architecture entry code, interrupt handling, allocators, and concrete
//! hypervisor/device drivers belong in platform crates and are not implemented here.

pub mod abi;
pub mod resource;

pub use abi::{ExitStatus, GUEST_ABI_VERSION, GuestAbi};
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
    Starting,
    Running,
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
    UsableMemorySizeOverflow,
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

pub struct Kernel<'a> {
    state: KernelState,
    boot_info: Option<BootInfo<'a>>,
    usable_memory_bytes: u64,
}

impl<'a> Kernel<'a> {
    pub const fn new() -> Self {
        Self {
            state: KernelState::Reset,
            boot_info: None,
            usable_memory_bytes: 0,
        }
    }

    pub const fn state(&self) -> KernelState {
        self.state
    }

    pub const fn usable_memory_bytes(&self) -> u64 {
        self.usable_memory_bytes
    }

    pub fn initialize(&mut self, boot_info: BootInfo<'a>) -> Result<(), BootError> {
        if self.state != KernelState::Reset {
            return Err(BootError::InvalidState);
        }
        let usable_memory_bytes = validate_boot_info(&boot_info)?;
        self.boot_info = Some(boot_info);
        self.usable_memory_bytes = usable_memory_bytes;
        self.state = KernelState::Ready;
        Ok(())
    }

    /// Initializes the platform, runs one application, then requests shutdown.
    /// Any platform or application error puts the kernel into `Faulted` state.
    pub fn run<P, F>(
        &mut self,
        platform: &mut P,
        application: F,
    ) -> Result<ExitStatus, RunError<P::Error>>
    where
        P: Platform,
        F: FnOnce(&mut P) -> Result<ExitStatus, P::Error>,
    {
        if self.state != KernelState::Ready {
            return Err(RunError::InvalidState);
        }
        self.state = KernelState::Starting;
        let Some(boot_info) = self.boot_info.as_ref() else {
            self.state = KernelState::Faulted;
            return Err(RunError::InvalidState);
        };
        if let Err(error) = platform.initialize(boot_info) {
            self.state = KernelState::Faulted;
            return Err(RunError::Platform(error));
        }

        self.state = KernelState::Running;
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
        self.state = if result.is_ok() {
            KernelState::Halted
        } else {
            KernelState::Faulted
        };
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
        if region.length == 0 || region.start.checked_add(region.length).is_none() {
            return Err(BootError::InvalidMemoryRegion);
        }
        let end = region.start + region.length;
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
            usable_memory_bytes = usable_memory_bytes
                .checked_add(region.length)
                .ok_or(BootError::UsableMemorySizeOverflow)?;
        }
    }
    if usable_memory_bytes == 0 {
        return Err(BootError::NoUsableMemory);
    }
    Ok(usable_memory_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    static MEMORY: [MemoryRegion; 2] = [
        MemoryRegion {
            start: 0x1000,
            length: 0x1000,
            kind: RegionKind::Usable,
        },
        MemoryRegion {
            start: 0x3000,
            length: 0x1000,
            kind: RegionKind::Reserved,
        },
    ];

    fn boot_info() -> BootInfo<'static> {
        BootInfo {
            magic: BOOT_INFO_MAGIC,
            abi_version: BOOT_ABI_VERSION,
            vmm: VmmKind::FirecrackerKvm,
            memory: &MEMORY,
        }
    }

    #[derive(Default)]
    struct FakePlatform {
        initialized: bool,
        shutdown: bool,
        console_bytes: usize,
        random_requested: usize,
    }

    impl GuestAbi for FakePlatform {
        type Error = ();

        fn console_write(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
            self.console_bytes += bytes.len();
            Ok(())
        }

        fn monotonic_time_ns(&self) -> u64 {
            123
        }

        fn fill_random(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
            output.fill(0x5a);
            self.random_requested += output.len();
            Ok(())
        }
    }

    impl Platform for FakePlatform {
        fn initialize(&mut self, _: &BootInfo<'_>) -> Result<(), Self::Error> {
            self.initialized = true;
            Ok(())
        }

        fn shutdown(&mut self) -> Result<(), Self::Error> {
            self.shutdown = true;
            Ok(())
        }
    }

    #[test]
    fn validates_boot_data_and_runs_one_application() {
        let mut kernel = Kernel::new();
        kernel.initialize(boot_info()).unwrap();
        assert_eq!(kernel.state(), KernelState::Ready);
        assert_eq!(kernel.usable_memory_bytes(), 0x1000);

        let mut platform = FakePlatform::default();
        let status = kernel
            .run(&mut platform, |platform| {
                platform.console_write(b"minivm online")?;
                let mut random = [0; 4];
                platform.fill_random(&mut random)?;
                assert_eq!(random, [0x5a; 4]);
                assert_eq!(platform.monotonic_time_ns(), 123);
                Ok(ExitStatus::SUCCESS)
            })
            .unwrap();

        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(kernel.state(), KernelState::Halted);
        assert!(platform.initialized);
        assert!(platform.shutdown);
        assert_eq!(platform.console_bytes, 13);
        assert_eq!(platform.random_requested, 4);
    }

    #[test]
    fn rejects_overlapping_memory_before_platform_initialization() {
        static OVERLAPPING: [MemoryRegion; 2] = [
            MemoryRegion {
                start: 0x1000,
                length: 0x2000,
                kind: RegionKind::Usable,
            },
            MemoryRegion {
                start: 0x2000,
                length: 0x1000,
                kind: RegionKind::Reserved,
            },
        ];
        let mut kernel = Kernel::new();
        let info = BootInfo {
            memory: &OVERLAPPING,
            ..boot_info()
        };
        assert_eq!(
            kernel.initialize(info),
            Err(BootError::OverlappingMemoryRegions)
        );
        assert_eq!(kernel.state(), KernelState::Reset);
    }

    #[test]
    fn enforces_lifecycle_transitions() {
        let mut kernel = Kernel::new();
        let mut platform = FakePlatform::default();
        assert_eq!(
            kernel.run(&mut platform, |_| Ok(ExitStatus::SUCCESS)),
            Err(RunError::InvalidState)
        );
        assert!(!platform.initialized);

        kernel.initialize(boot_info()).unwrap();
        kernel
            .run(&mut platform, |_| Ok(ExitStatus::SUCCESS))
            .unwrap();
        assert_eq!(
            kernel.run(&mut platform, |_| Ok(ExitStatus::SUCCESS)),
            Err(RunError::InvalidState)
        );
    }
}
