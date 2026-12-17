//! Boots a Xen PVH ELF guest on KVM and collects its debug console.
//!
//! The monitor validates the image with [`minivm::ElfImage`], copies its load segments into
//! KVM-backed guest RAM with [`minivm::ElfImage::load_into`], writes the PVH start-info block, and
//! starts the vCPU in 32-bit protected mode with paging off.
//!
//! Until the guest loads its own IDT, a monitor-provided GDT, IDT, and boot stack route every CPU
//! exception to a stub that reports it, so a fault fails the boot with
//! [`VmmError::GuestException`] naming the vector, error code, and `eip` instead of a bare triple
//! fault. The stubs report through port `0x503`, which is therefore not available to a device.
//! This boot data occupies guest-physical `0x6000..0x7000`, and no load segment may overlap it.
//!
//! The monitor has a virtual timer: with [`BootConfig::timer_interrupts`] set, a guest that halts
//! with interrupts enabled is woken by interrupt vector [`TIMER_VECTOR`] instead of stopping, up
//! to that many times. Time passes only while the guest idles, so a run is deterministic. The
//! guest handles the interrupt through its own IDT; there is no interrupt controller.
//!
//! The device model is a debug console, a debug-exit port, and a polling UART. Bytes the
//! guest writes to [`CONSOLE_PORT`] are collected as console output. So are the bytes it
//! transmits through the 16550-style UART at [`UART_PORT`] (`0x3F8..=0x3FF`): both feed one
//! console buffer in the order written, under the one [`BootConfig::max_console_bytes`] bound.
//! The UART reports an always-empty transmitter, preserves its writable registers, and supports
//! a one-byte loopback receiver for probing. The divisor-latch bit redirects offsets 0 and 1 to
//! the baud divisor. There is no external receiver, FIFO, or UART interrupt; interrupt identification
//! always reports no interrupt pending. Only one-byte accesses are served, string `outsb` and
//! `insb` included, with read side effects applied per byte. A write
//! to [`DEBUG_EXIT_PORT`] stops the guest with an exit code; `hlt` also stops it. Any other port
//! access, any access to guest-physical memory outside RAM, and any other vCPU exit fail the boot
//! with a typed error instead of being skipped.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod exceptions;
mod guest_ram;
mod pvh;
mod uart;

use minivm::{ElfError, ElfImage, ElfLoadError};
use sandbox_hal::kvm::{Exit, Kvm, KvmError, Regs, Vcpu};

use exceptions::EXCEPTION_PORT;
use guest_ram::GuestRam;
use pvh::{BOOT_DATA_GPA, BOOT_DATA_LEN};
use uart::Uart;

/// The first port of the UART: the transmit holding register of a 16550-style COM1. The UART
/// answers ports `0x3F8..=0x3FF` to one-byte accesses.
pub const UART_PORT: u16 = uart::UART_PORT;

/// The debug console port: guest `out` instructions to it are collected as console output.
pub const CONSOLE_PORT: u16 = 0xE9;

/// The debug-exit port: the first guest `out` to it stops the vCPU with
/// [`StopReason::DebugExit`].
///
/// The port number is the default of QEMU's `isa-debug-exit` device, but the exit code is the
/// written value itself, read little-endian from a 1-, 2-, or 4-byte access, where QEMU reports
/// `(value << 1) | 1`. A string `outs` stops at its first access, so only that access's value is
/// the code.
pub const DEBUG_EXIT_PORT: u16 = 0x501;

/// The interrupt vector of the monitor's virtual timer, the first vector after the 32 CPU
/// exceptions. The guest must install an IDT gate for it before it halts with interrupts enabled.
pub const TIMER_VECTOR: u8 = 0x20;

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
    /// The most console bytes collected, from [`CONSOLE_PORT`] and the UART together, before the
    /// boot fails with [`VmmError::ConsoleLimit`].
    pub max_console_bytes: usize,
    /// The most timer interrupts delivered, each one waking the guest from a `hlt` that it
    /// executes with interrupts enabled. A `hlt` after the last one, or with interrupts
    /// disabled, stops the guest with [`StopReason::Halt`].
    pub timer_interrupts: u32,
}

impl Default for BootConfig {
    /// Returns 16 MiB of guest RAM, a budget of 1000 exits, 64 KiB of console output, and no
    /// timer interrupts.
    fn default() -> Self {
        Self {
            memory_bytes: DEFAULT_MEMORY_BYTES,
            max_exits: DEFAULT_MAX_EXITS,
            max_console_bytes: DEFAULT_MAX_CONSOLE_BYTES,
            timer_interrupts: 0,
        }
    }
}

/// Why a guest stopped without an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopReason {
    /// The guest executed `hlt`.
    Halt,
    /// The guest wrote `code` to [`DEBUG_EXIT_PORT`].
    DebugExit { code: u32 },
}

/// A guest that stopped cleanly, with why it stopped and the console output it produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    reason: StopReason,
    console: Vec<u8>,
    exits: u64,
    interrupts: u32,
}

impl Stopped {
    /// Returns why the guest stopped.
    pub fn reason(&self) -> StopReason {
        self.reason
    }

    /// Returns the bytes the guest wrote to [`CONSOLE_PORT`] or transmitted through the UART at
    /// [`UART_PORT`], in the order it wrote them.
    pub fn console(&self) -> &[u8] {
        &self.console
    }

    /// Returns the number of vCPU exits served, including the one that stopped the guest.
    pub fn exits(&self) -> u64 {
        self.exits
    }

    /// Returns the number of timer interrupts delivered to the guest.
    pub fn interrupts(&self) -> u32 {
        self.interrupts
    }
}

/// Boots the PVH ELF executable `image` on KVM and runs it until it halts or writes to
/// [`DEBUG_EXIT_PORT`]. A `hlt` with interrupts enabled instead delivers [`TIMER_VECTOR`] while
/// `config.timer_interrupts` allows it.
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
/// unaligned or oversized memory size. Returns [`VmmError::OverlapsBootData`] when a load segment
/// overlaps the monitor's boot data, [`VmmError::Load`] when a load segment does not fit in guest
/// RAM, and [`VmmError::GuestWrite`] when the boot data does not fit in guest RAM.
///
/// While the guest runs, returns [`VmmError::ExitLimit`] when it does not stop within
/// `config.max_exits` exits, and [`VmmError::ConsoleLimit`] when console output exceeds
/// `config.max_console_bytes`. Returns [`VmmError::UnhandledPortRead`],
/// [`VmmError::UnhandledPortWrite`], [`VmmError::UnhandledMmioRead`], or
/// [`VmmError::UnhandledMmioWrite`] for an access that no device serves, and
/// [`VmmError::GuestException`] when a CPU exception reaches the monitor's IDT. Returns
/// [`VmmError::Kvm`] when the registers of that exception cannot be read or a timer interrupt
/// cannot be queued, and
/// [`VmmError::UnexpectedExit`] for any other exit, such as the shutdown that follows a triple
/// fault.
pub fn boot_pvh(image: &[u8], config: &BootConfig) -> Result<Stopped, VmmError> {
    let elf = ElfImage::parse(image).map_err(VmmError::Elf)?;
    let entry = elf.pvh_entry().ok_or(VmmError::NoPvhEntry)?;
    check_pvh_entry(&elf, entry)?;
    if let Some(segment) = elf
        .segments()
        .find(|segment| pvh::overlaps_boot_data(segment.physical_address(), segment.memory_size()))
    {
        return Err(VmmError::OverlapsBootData {
            address: segment.physical_address(),
        });
    }
    let kvm = Kvm::open()?;
    let mut vm = kvm.create_vm()?;
    vm.add_memory(0, 0, config.memory_bytes)?;
    elf.load_into(&mut GuestRam::new(&mut vm))
        .map_err(VmmError::Load)?;
    // `usize` widens to `u64` losslessly; the assertion at the top of this module checks it.
    let boot_data = pvh::boot_data(config.memory_bytes as u64);
    vm.write_memory(u64::from(BOOT_DATA_GPA), &boot_data)
        .map_err(|source| VmmError::GuestWrite {
            address: u64::from(BOOT_DATA_GPA),
            source,
        })?;
    // `vcpu` is declared after `vm`, so it is dropped first and never outlives the guest memory.
    let mut vcpu = vm.create_vcpu(0)?;
    vcpu.set_sregs(&pvh::entry_sregs())?;
    vcpu.set_regs(&pvh::entry_regs(entry))?;
    run_until_stopped(&mut vcpu, config)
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

fn run_until_stopped(vcpu: &mut Vcpu, config: &BootConfig) -> Result<Stopped, VmmError> {
    let max_exits = config.max_exits;
    let max_console_bytes = config.max_console_bytes;
    let mut console = Vec::new();
    let mut uart = Uart::default();
    let mut pending_input: Option<Vec<u8>> = None;
    let mut exits: u64 = 0;
    let mut interrupts: u32 = 0;
    loop {
        if exits == max_exits {
            return Err(VmmError::ExitLimit { limit: max_exits });
        }
        let exit = vcpu.resume(pending_input.take().as_deref())?;
        exits += 1;
        let reason = match exit {
            Exit::IoOut {
                port: CONSOLE_PORT,
                data,
                ..
            } => {
                append_console(&mut console, &data, max_console_bytes)?;
                continue;
            }
            Exit::IoOut {
                port,
                size: 1,
                data,
            } if Uart::serves(port) => {
                let transmitted: Vec<u8> = data
                    .iter()
                    .filter_map(|byte| uart.write(port, *byte))
                    .collect();
                append_console(&mut console, &transmitted, max_console_bytes)?;
                continue;
            }
            Exit::IoIn {
                port,
                size: 1,
                count,
            } if Uart::serves(port) => {
                // Each string access consumes data or clears status independently.
                pending_input = Some((0..count).map(|_| uart.read(port)).collect());
                continue;
            }
            Exit::IoOut {
                port: DEBUG_EXIT_PORT,
                size,
                data,
            } => StopReason::DebugExit {
                code: debug_exit_code(size, &data),
            },
            Exit::Hlt if interrupts < config.timer_interrupts && vcpu.ready_for_interrupt() => {
                vcpu.inject_interrupt(TIMER_VECTOR)?;
                interrupts += 1;
                continue;
            }
            Exit::Hlt => StopReason::Halt,
            Exit::IoOut {
                port: EXCEPTION_PORT,
                ..
            } => return Err(guest_exception(&vcpu.regs()?)),
            Exit::IoIn { port, size, .. } => {
                return Err(VmmError::UnhandledPortRead { port, size });
            }
            Exit::IoOut { port, size, data } => {
                return Err(VmmError::UnhandledPortWrite { port, size, data });
            }
            Exit::MmioRead { address, len } => {
                return Err(VmmError::UnhandledMmioRead { address, len });
            }
            Exit::MmioWrite { address, data } => {
                return Err(VmmError::UnhandledMmioWrite { address, data });
            }
            other => return Err(VmmError::UnexpectedExit { exit: other }),
        };
        return Ok(Stopped {
            reason,
            console,
            exits,
            interrupts,
        });
    }
}

/// Appends `bytes` to the console, or fails without appending when that would pass `limit`.
fn append_console(console: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), VmmError> {
    if bytes.len() > limit.saturating_sub(console.len()) {
        return Err(VmmError::ConsoleLimit { limit });
    }
    console.extend_from_slice(bytes);
    Ok(())
}

/// Returns the exception that an exception stub reported in its registers.
fn guest_exception(regs: &Regs) -> VmmError {
    let [vector, ..] = regs.rax.to_le_bytes();
    VmmError::GuestException {
        vector,
        error_code: low_u32(regs.rbx),
        instruction_pointer: low_u32(regs.rcx),
    }
}

/// Returns the low 32 bits of a register, which is all a 32-bit guest defines.
fn low_u32(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// Returns the little-endian value of the first `size`-byte access in `data`.
///
/// Port accesses are at most four bytes wide, so the value fits in a `u32`.
fn debug_exit_code(size: u8, data: &[u8]) -> u32 {
    data.iter()
        .take(usize::from(size))
        .rev()
        .fold(0, |code, byte| (code << 8) | u32::from(*byte))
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
    /// A load segment at `address` overlaps the monitor's boot data: the PVH start-info block,
    /// GDT, IDT, exception stubs, and boot stack.
    #[error(
        "load segment at {address:#x} overlaps the monitor's boot data at {start:#x}..{end:#x}",
        start = BOOT_DATA_GPA,
        end = BOOT_DATA_GPA + BOOT_DATA_LEN
    )]
    OverlapsBootData { address: u64 },
    /// The guest did not stop within `limit` vCPU exits.
    #[error("guest did not stop within {limit} vCPU exits")]
    ExitLimit { limit: u64 },
    /// The guest exceeded the configured console byte budget, counting the debug console and the
    /// UART together.
    #[error("guest debug-console output exceeded the {limit}-byte limit")]
    ConsoleLimit { limit: usize },
    /// The guest read `size` bytes from an I/O port that has no device, or from a UART port with
    /// an access that is not one byte wide.
    #[error("guest read I/O port {port:#x} with a {size}-byte access, but no device serves it")]
    UnhandledPortRead { port: u16, size: u8 },
    /// The guest wrote `data`, in accesses of `size` bytes, to an I/O port that has no device, or
    /// to a UART port with accesses that are not one byte wide.
    #[error("guest wrote I/O port {port:#x} with {size}-byte accesses, but no device serves it")]
    UnhandledPortWrite { port: u16, size: u8, data: Vec<u8> },
    /// The guest read `len` bytes at a guest-physical address that is neither RAM nor a device.
    #[error(
        "guest read guest-physical address {address:#x} with a {len}-byte access, but it is \
         neither RAM nor a device"
    )]
    UnhandledMmioRead { address: u64, len: u32 },
    /// The guest wrote `data` at a guest-physical address that is neither RAM nor a device.
    #[error(
        "guest wrote guest-physical address {address:#x} with a {len}-byte access, but it is \
         neither RAM nor a device",
        len = data.len()
    )]
    UnhandledMmioWrite { address: u64, data: Vec<u8> },
    /// The guest raised CPU exception `vector` while the monitor's IDT was loaded. `error_code` is
    /// zero for vectors that push none, and `instruction_pointer` is the `eip` the CPU pushed: the
    /// faulting instruction for a fault, or the next one for a trap such as `int3`.
    #[error(
        "guest raised CPU exception {vector} with error code {error_code:#x} at eip \
         {instruction_pointer:#x}"
    )]
    GuestException {
        vector: u8,
        error_code: u32,
        instruction_pointer: u32,
    },
    /// The guest made a vCPU exit that the monitor does not serve, such as a shutdown.
    #[error("guest made an unexpected vCPU exit: {exit:?}")]
    UnexpectedExit { exit: Exit },
}
