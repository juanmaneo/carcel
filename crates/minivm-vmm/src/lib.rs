//! Boots a Xen PVH ELF guest on KVM and collects its debug console.
//!
//! The monitor validates the image with [`minivm::ElfImage`], copies its load segments into
//! KVM-backed guest RAM with [`minivm::ElfImage::load_into`], writes the PVH start-info block, and
//! starts the vCPU in 32-bit protected mode with paging off. Bytes the guest writes to port `0xE9`
//! are collected as console output until it executes `hlt`.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod guest_ram;
mod pvh;

use minivm::{ElfError, ElfImage, ElfLoadError};
use sandbox_hal::kvm::{Exit, Kvm, KvmError, Vcpu};

use guest_ram::GuestRam;
use pvh::START_INFO_GPA;

/// The debug console port: guest `out` instructions to it are collected as console output.
const CONSOLE_PORT: u16 = 0xE9;
const DEFAULT_MEMORY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_EXITS: u64 = 1000;
const DEFAULT_MAX_CONSOLE_BYTES: usize = 64 * 1024;

const _: () = assert!(
    usize::BITS <= u64::BITS,
    "guest sizes are converted from usize to u64, which needs a host no wider than 64 bits"
);

/// Guest RAM size and the exit budget for one [`boot_pvh`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootConfig {
    /// Bytes of guest RAM, mapped at guest-physical address zero. Must be a multiple of the
    /// host page size, which KVM enforces.
    pub memory_bytes: usize,
    /// The most vCPU exits served before the boot fails with [`VmmError::ExitLimit`].
    pub max_exits: u64,
    /// The most debug-console bytes collected before the boot fails with [`VmmError::ConsoleLimit`].
    pub max_console_bytes: usize,
}

impl Default for BootConfig {
    /// Returns 16 MiB of guest RAM and a budget of 1000 exits.
    fn default() -> Self {
        Self {
            memory_bytes: DEFAULT_MEMORY_BYTES,
            max_exits: DEFAULT_MAX_EXITS,
            max_console_bytes: DEFAULT_MAX_CONSOLE_BYTES,
        }
    }
}

/// A guest that executed `hlt`, with the console output it produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Halted {
    console: Vec<u8>,
    exits: u64,
}

impl Halted {
    /// Returns the bytes the guest wrote to port `0xE9`, in order.
    pub fn console(&self) -> &[u8] {
        &self.console
    }

    /// Returns the number of vCPU exits served, including the final `hlt`.
    pub fn exits(&self) -> u64 {
        self.exits
    }
}

/// Boots the PVH ELF executable `image` on KVM and runs it until it halts.
///
/// The image is loaded at its ELF physical addresses in `config.memory_bytes` of guest RAM. The
/// vCPU starts at the PVH entry from the image's Xen note, in 32-bit protected mode, with `ebx`
/// holding the guest-physical address of the start-info block.
///
/// # Errors
///
/// Returns [`VmmError::Elf`] when `image` is not a valid ELF executable,
/// [`VmmError::NoPvhEntry`] when it has no PVH entry note, and
/// [`VmmError::PvhEntryNotExecutable`] when that entry is not inside an executable load segment.
/// Returns [`VmmError::Kvm`] when KVM is unavailable or refuses a request, for example for an
/// unaligned or oversized memory size. Returns [`VmmError::OverlapsStartInfo`] when a load segment
/// overlaps the start-info block, [`VmmError::Load`] when a load segment does not fit in guest
/// RAM, and [`VmmError::GuestWrite`] when the start-info block does not fit in guest RAM. Returns [`VmmError::ExitLimit`] when the guest does not halt within
/// `config.max_exits` exits, [`VmmError::ConsoleLimit`] when console output exceeds
/// `config.max_console_bytes`, and [`VmmError::UnexpectedExit`] for any exit other than a console
/// write or `hlt`.
pub fn boot_pvh(image: &[u8], config: &BootConfig) -> Result<Halted, VmmError> {
    let elf = ElfImage::parse(image).map_err(VmmError::Elf)?;
    let entry = elf.pvh_entry().ok_or(VmmError::NoPvhEntry)?;
    check_pvh_entry(&elf, entry)?;
    if let Some(segment) = elf
        .segments()
        .find(|segment| pvh::overlaps_start_info(segment.physical_address(), segment.memory_size()))
    {
        return Err(VmmError::OverlapsStartInfo {
            address: segment.physical_address(),
        });
    }
    let kvm = Kvm::open()?;
    let mut vm = kvm.create_vm()?;
    vm.add_memory(0, 0, config.memory_bytes)?;
    elf.load_into(&mut GuestRam::new(&mut vm))
        .map_err(VmmError::Load)?;
    // `usize` widens to `u64` losslessly; the assertion at the top of this module checks it.
    let start_info = pvh::start_info(config.memory_bytes as u64);
    vm.write_memory(START_INFO_GPA, &start_info)
        .map_err(|source| VmmError::GuestWrite {
            address: START_INFO_GPA,
            source,
        })?;
    // `vcpu` is declared after `vm`, so it is dropped first and never outlives the guest memory.
    let mut vcpu = vm.create_vcpu(0)?;
    vcpu.set_sregs(&pvh::entry_sregs())?;
    vcpu.set_regs(&pvh::entry_regs(entry))?;
    run_until_halt(&mut vcpu, config.max_exits, config.max_console_bytes)
}

/// Checks that the PVH entry, a guest-physical address, lies inside an executable load segment.
///
/// The ELF parser checks only the header's virtual entry point; the PVH note is a separate
/// physical address that the vCPU starts at, so it is checked against the physical ranges.
fn check_pvh_entry(elf: &ElfImage<'_>, entry: u32) -> Result<(), VmmError> {
    let entry_address = u64::from(entry);
    let executable = elf.segments().any(|segment| {
        segment.flags().executable()
            && entry_address
                .checked_sub(segment.physical_address())
                .is_some_and(|offset| offset < segment.memory_size())
    });
    if executable {
        Ok(())
    } else {
        Err(VmmError::PvhEntryNotExecutable { entry })
    }
}

fn run_until_halt(
    vcpu: &mut Vcpu,
    max_exits: u64,
    max_console_bytes: usize,
) -> Result<Halted, VmmError> {
    let mut console = Vec::new();
    let mut exits: u64 = 0;
    loop {
        if exits == max_exits {
            return Err(VmmError::ExitLimit { limit: max_exits });
        }
        let exit = vcpu.run()?;
        exits += 1;
        match exit {
            Exit::IoOut {
                port: CONSOLE_PORT,
                data,
                ..
            } => {
                let remaining_bytes = max_console_bytes.saturating_sub(console.len());
                if data.len() > remaining_bytes {
                    return Err(VmmError::ConsoleLimit {
                        limit: max_console_bytes,
                    });
                }
                console.extend_from_slice(&data);
            }
            Exit::Hlt => return Ok(Halted { console, exits }),
            other => return Err(VmmError::UnexpectedExit { exit: other }),
        }
    }
}

/// Errors from booting a PVH guest.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VmmError {
    /// The image is not a valid ELF executable; the parser's reason is the source.
    #[error("guest image is not a valid ELF executable")]
    Elf(#[source] ElfError),
    /// The image has no Xen PVH entry note, so it cannot boot through the PVH ABI.
    #[error("guest image has no Xen PVH entry note")]
    NoPvhEntry,
    /// The PVH entry is not inside an executable load segment's guest-physical range.
    #[error("PVH entry {entry:#x} is not inside an executable load segment")]
    PvhEntryNotExecutable { entry: u32 },
    /// A KVM request failed.
    #[error(transparent)]
    Kvm(#[from] KvmError),
    /// The `minivm` loader could not copy a load segment into guest RAM, because the segment is
    /// not entirely inside it. The source names the failing guest-physical address.
    #[error("could not load the guest image into guest RAM")]
    Load(#[source] ElfLoadError<KvmError>),
    /// The start-info write at `address` failed, because the range is outside guest RAM.
    #[error("could not write guest memory at {address:#x}")]
    GuestWrite {
        address: u64,
        #[source]
        source: KvmError,
    },
    /// A load segment at `address` overlaps the PVH start-info block.
    #[error("load segment at {address:#x} overlaps the PVH start-info block")]
    OverlapsStartInfo { address: u64 },
    /// The guest did not halt within `limit` vCPU exits.
    #[error("guest did not halt within {limit} vCPU exits")]
    ExitLimit { limit: u64 },
    /// The guest exceeded the configured debug-console byte budget.
    #[error("guest debug-console output exceeded the {limit}-byte limit")]
    ConsoleLimit { limit: usize },
    /// The guest made an exit that the monitor does not serve.
    #[error("guest made an unexpected vCPU exit: {exit:?}")]
    UnexpectedExit { exit: Exit },
}
