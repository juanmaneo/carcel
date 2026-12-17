//! Safe wrapper over the Linux KVM API on x86_64 hosts.
//!
//! The wrapper opens `/dev/kvm`, creates a VM with host-backed guest memory and vCPUs, and runs
//! a vCPU until it exits to the host. The raw ioctl and mmap calls are confined to `kvm/sys.rs`.

mod abi;
mod sys;

use std::ffi::c_int;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};

pub use abi::{Dtable, Regs, Segment, Sregs};
use abi::{Interrupt, UserMemoryRegion};

const _: () = assert!(
    usize::BITS == 64,
    "guest addresses and mapping lengths are converted between u64 and usize, which needs a 64-bit host"
);

const KVM_DEVICE: &str = "/dev/kvm";

/// An open handle to `/dev/kvm` that has passed the API version check.
#[derive(Debug)]
pub struct Kvm {
    fd: OwnedFd,
    run_size: usize,
}

impl Kvm {
    /// Opens `/dev/kvm` and checks that the kernel reports API version 12.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Open`] when the device cannot be opened, for example when it is
    /// missing, not accessible, or the process has no free file descriptors. Returns
    /// [`KvmError::ApiVersion`] when the kernel reports another version, and
    /// [`KvmError::Ioctl`] when a query fails.
    pub fn open() -> Result<Self, KvmError> {
        let file = File::options()
            .read(true)
            .write(true)
            .open(KVM_DEVICE)
            .map_err(KvmError::Open)?;
        let fd = OwnedFd::from(file);
        ioctl_result(
            Request::ApiVersion,
            sys::call_none(fd.as_fd(), abi::GET_API_VERSION, 0),
        )
        .and_then(check_api_version)?;
        let reported = ioctl_result(
            Request::VcpuMmapSize,
            sys::call_none(fd.as_fd(), abi::GET_VCPU_MMAP_SIZE, 0),
        )?;
        // `u32` widens to `usize` losslessly on every supported target.
        let run_size = reported.cast_unsigned() as usize;
        Ok(Self { fd, run_size })
    }

    /// Creates an empty virtual machine that has no memory and no vCPUs.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::CreateVm`] when the kernel refuses, for
    /// example when the process has reached its file descriptor limit.
    pub fn create_vm(&self) -> Result<Vm, KvmError> {
        let raw = ioctl_result(
            Request::CreateVm,
            sys::call_none(self.fd.as_fd(), abi::CREATE_VM, 0),
        )?;
        Ok(Vm {
            fd: sys::adopt_fd(raw),
            memory: Vec::new(),
            run_size: self.run_size,
        })
    }
}

/// One guest memory slot: host memory mapped at a guest-physical address.
#[derive(Debug)]
struct MemorySlot {
    guest_start: u64,
    mapping: sys::Mapping,
}

impl MemorySlot {
    /// Returns the host bytes for `len` bytes at `guest_physical`, when the whole range is
    /// inside this slot.
    fn window(&mut self, guest_physical: u64, len: usize) -> Option<&mut [u8]> {
        let offset = guest_physical.checked_sub(self.guest_start)? as usize;
        self.mapping.bytes_mut().get_mut(offset..)?.get_mut(..len)
    }
}

/// A virtual machine: guest memory slots and the vCPUs that run them.
#[derive(Debug)]
pub struct Vm {
    fd: OwnedFd,
    memory: Vec<MemorySlot>,
    run_size: usize,
}

impl Vm {
    /// Adds a zeroed memory slot of `size` bytes at guest-physical address `guest_physical`.
    ///
    /// The kernel requires page-aligned addresses and sizes, and it rejects a slot that
    /// overlaps an existing one or that uses an id already in use.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Map`] when the host cannot map `size` bytes, and
    /// [`KvmError::Ioctl`] with [`Request::SetUserMemoryRegion`] when the kernel rejects the
    /// slot. The host mapping is released in both cases.
    pub fn add_memory(
        &mut self,
        slot: u32,
        guest_physical: u64,
        size: usize,
    ) -> Result<(), KvmError> {
        let mapping =
            sys::Mapping::anonymous(size).map_err(|source| KvmError::Map { len: size, source })?;
        let region = UserMemoryRegion {
            slot,
            // No flags are set: the slot is ordinary writable RAM with no dirty logging.
            flags: 0,
            guest_phys_addr: guest_physical,
            // `usize` widens to `u64` losslessly on every supported target.
            memory_size: size as u64,
            userspace_addr: mapping.address(),
        };
        ioctl_result(
            Request::SetUserMemoryRegion,
            sys::call_write(self.fd.as_fd(), abi::SET_USER_MEMORY_REGION, region),
        )?;
        self.memory.push(MemorySlot {
            guest_start: guest_physical,
            mapping,
        });
        Ok(())
    }

    /// Copies `bytes` into guest memory at guest-physical address `guest_physical`.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::GuestRange`] when the range is not entirely inside one memory slot.
    pub fn write_memory(&mut self, guest_physical: u64, bytes: &[u8]) -> Result<(), KvmError> {
        self.guest_window(guest_physical, bytes.len())?
            .copy_from_slice(bytes);
        Ok(())
    }

    /// Sets `len` bytes of guest memory at guest-physical address `guest_physical` to zero.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::GuestRange`] when the range is not entirely inside one memory slot.
    pub fn zero_memory(&mut self, guest_physical: u64, len: u64) -> Result<(), KvmError> {
        // `u64` narrows to `usize` losslessly on the 64-bit hosts asserted above.
        self.guest_window(guest_physical, len as usize)?.fill(0);
        Ok(())
    }

    fn guest_window(&mut self, guest_physical: u64, len: usize) -> Result<&mut [u8], KvmError> {
        self.memory
            .iter_mut()
            .find_map(|slot| slot.window(guest_physical, len))
            .ok_or(KvmError::GuestRange {
                start: guest_physical,
                len,
            })
    }

    /// Creates the in-kernel interrupt controller: the local APIC, I/O APIC, and PIC pair.
    ///
    /// It must be created before the first vCPU. Once it exists the kernel delivers interrupts
    /// itself, and [`Vcpu::inject_interrupt`] is refused.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::CreateIrqchip`] when the kernel refuses, for
    /// example with `EEXIST` when the controller already exists, or with `EINVAL` when a vCPU
    /// has already been created.
    pub fn create_irqchip(&self) -> Result<(), KvmError> {
        ioctl_result(
            Request::CreateIrqchip,
            sys::call_none(self.fd.as_fd(), abi::CREATE_IRQCHIP, 0),
        )?;
        Ok(())
    }

    /// Creates vCPU `id` and maps its `kvm_run` area.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::CreateVcpu`] when the kernel refuses, for
    /// example for a duplicate id or when the file descriptor limit is reached. Returns
    /// [`KvmError::Map`] when the run area cannot be mapped.
    pub fn create_vcpu(&self, id: u32) -> Result<Vcpu, KvmError> {
        // `u32` widens to `usize` losslessly on every supported target.
        let raw = ioctl_result(
            Request::CreateVcpu,
            sys::call_none(self.fd.as_fd(), abi::CREATE_VCPU, id as usize),
        )?;
        let fd = sys::adopt_fd(raw);
        let run =
            sys::Mapping::shared(fd.as_fd(), self.run_size).map_err(|source| KvmError::Map {
                len: self.run_size,
                source,
            })?;
        Ok(Vcpu { fd, run })
    }
}

/// Whether the next [`Vcpu::run`] returns at once with `EINTR`, which the kernel implements with
/// the `immediate_exit` field of `kvm_run`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmediateExit {
    /// `KVM_RUN` runs the guest as usual.
    Disabled,
    /// `KVM_RUN` returns `EINTR` without entering the guest.
    Enabled,
}

/// One virtual CPU of a [`Vm`].
#[derive(Debug)]
pub struct Vcpu {
    fd: OwnedFd,
    run: sys::Mapping,
}

impl Vcpu {
    /// Returns the general-purpose registers.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::GetRegs`] when the kernel refuses.
    pub fn regs(&self) -> Result<Regs, KvmError> {
        ioctl_result(
            Request::GetRegs,
            sys::call_read(self.fd.as_fd(), abi::GET_REGS),
        )
    }

    /// Sets the general-purpose registers.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::SetRegs`] when the kernel refuses.
    pub fn set_regs(&mut self, regs: &Regs) -> Result<(), KvmError> {
        ioctl_result(
            Request::SetRegs,
            sys::call_write(self.fd.as_fd(), abi::SET_REGS, *regs),
        )
    }

    /// Returns the segment, descriptor-table, and control registers.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::GetSregs`] when the kernel refuses.
    pub fn sregs(&self) -> Result<Sregs, KvmError> {
        ioctl_result(
            Request::GetSregs,
            sys::call_read(self.fd.as_fd(), abi::GET_SREGS),
        )
    }

    /// Sets the segment, descriptor-table, and control registers.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::SetSregs`] when the kernel rejects the state,
    /// for example a control register with a reserved bit set.
    pub fn set_sregs(&mut self, sregs: &Sregs) -> Result<(), KvmError> {
        ioctl_result(
            Request::SetSregs,
            sys::call_write(self.fd.as_fd(), abi::SET_SREGS, *sregs),
        )
    }

    /// Sets whether the next [`Vcpu::run`] returns at once.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::RunAreaOutOfBounds`] when the run area is shorter than its header.
    pub fn set_immediate_exit(&mut self, mode: ImmediateExit) -> Result<(), KvmError> {
        write_immediate_exit(self.run.bytes_mut(), mode)
    }

    /// Returns whether the guest can take an interrupt now, as of the last [`Vcpu::run`].
    ///
    /// This is the kernel's `ready_for_interrupt_injection`: the guest has interrupts enabled,
    /// is not in an interrupt shadow such as the instruction after `sti`, and has no interrupt
    /// already queued. It is `false` before the first run, when the kernel has reported nothing.
    #[must_use]
    pub fn ready_for_interrupt(&self) -> bool {
        self.run
            .bytes()
            .get(abi::RUN_READY_FOR_INTERRUPT_INJECTION)
            .is_some_and(|flag| *flag != 0)
    }

    /// Queues external interrupt `vector` for the guest, to be delivered when the vCPU next runs.
    ///
    /// The caller decides when to inject; check [`Vcpu::ready_for_interrupt`] first, because the
    /// kernel queues the vector without checking that the guest can take it. This works only
    /// while the VM has no in-kernel interrupt controller.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::Interrupt`] when the kernel refuses, with
    /// `ENXIO` when the VM has an in-kernel interrupt controller.
    pub fn inject_interrupt(&mut self, vector: u8) -> Result<(), KvmError> {
        ioctl_result(
            Request::Interrupt,
            sys::call_write(
                self.fd.as_fd(),
                abi::INTERRUPT,
                Interrupt {
                    irq: u32::from(vector),
                },
            ),
        )
    }

    /// Runs the vCPU until it exits to the host, and decodes the exit.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::Ioctl`] with [`Request::Run`] when `KVM_RUN` fails, for example with
    /// `EINTR` after [`ImmediateExit::Enabled`]. Returns [`KvmError::RunAreaOutOfBounds`] when
    /// the exit data lies outside the run area.
    pub fn run(&mut self) -> Result<Exit, KvmError> {
        ioctl_result(Request::Run, sys::call_none(self.fd.as_fd(), abi::RUN, 0))?;
        decode_exit(self.run.bytes())
    }

    /// Runs the vCPU like [`Vcpu::run`], after first completing a pending port read with `io_in`.
    ///
    /// Pass `Some` with exactly `size * count` bytes when the previous exit was an
    /// [`Exit::IoIn`], which the guest receives as the result of its read, and `None` after any
    /// other exit. The kernel completes a pending read only on the next `KVM_RUN`, so this is the
    /// only way to answer one.
    ///
    /// # Errors
    ///
    /// Returns [`KvmError::IoInLength`] when `io_in` is not `size * count` bytes long, and
    /// [`KvmError::RunAreaOutOfBounds`] when the kernel's data area lies outside the run area;
    /// in both cases the guest does not run. Otherwise returns what [`Vcpu::run`] returns.
    pub fn resume(&mut self, io_in: Option<&[u8]>) -> Result<Exit, KvmError> {
        if let Some(data) = io_in {
            write_io_in(self.run.bytes_mut(), data)?;
        }
        self.run()
    }
}

/// Why a vCPU stopped running, decoded from `kvm_run`.
///
/// Exits that this wrapper does not decode arrive as [`Exit::Unknown`] with the raw reason.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exit {
    /// The guest read `size` bytes from `port`, `count` times in a row for a string
    /// instruction. The host must supply them with [`Vcpu::resume`], not [`Vcpu::run`], to continue.
    IoIn { port: u16, size: u8, count: u32 },
    /// The guest wrote `data` to `port`, one access of `size` bytes at a time.
    IoOut { port: u16, size: u8, data: Vec<u8> },
    /// The guest read `len` bytes at guest-physical `address`, which no memory slot backs. The
    /// host must supply them, and this wrapper does not complete the access.
    MmioRead { address: u64, len: u32 },
    /// The guest wrote `data` at guest-physical `address`, which no memory slot backs.
    MmioWrite { address: u64, data: Vec<u8> },
    /// The guest executed `hlt`.
    Hlt,
    /// The guest triple-faulted or otherwise asked for a reset.
    Shutdown,
    /// The hardware rejected the guest state on entry.
    FailEntry { hardware_reason: u64 },
    /// KVM hit an internal error and reported its `suberror` code.
    InternalError { suberror: u32 },
    /// Any other exit reason, reported as the raw `KVM_EXIT_*` number.
    Unknown { reason: u32 },
}

/// Writes `mode` into the `immediate_exit` field of a `kvm_run` area.
///
/// `run` is the mapped run area, or any buffer laid out the same way. Only its header is read or
/// written, and the other bytes are left alone.
///
/// # Errors
///
/// Returns [`KvmError::RunAreaOutOfBounds`] when `run` is shorter than the header that holds
/// the field.
pub fn write_immediate_exit(run: &mut [u8], mode: ImmediateExit) -> Result<(), KvmError> {
    let header = run
        .first_chunk_mut::<{ abi::RUN_HEADER_LEN }>()
        .ok_or(KvmError::RunAreaOutOfBounds)?;
    header[abi::RUN_IMMEDIATE_EXIT] = match mode {
        ImmediateExit::Disabled => 0,
        ImmediateExit::Enabled => 1,
    };
    Ok(())
}

/// Writes the data of a pending port read into a `kvm_run` area.
///
/// `run` is the mapped run area, or a buffer laid out the same way, that holds an I/O exit. The
/// header's `size * count` bytes are what the kernel reads back on the next `KVM_RUN`, so `data`
/// must be exactly that long. The other bytes of `run` are left alone.
///
/// # Errors
///
/// Returns [`KvmError::RunAreaOutOfBounds`] when `run` is shorter than its header or the data
/// offset that the kernel reports leaves no room for `data`, and [`KvmError::IoInLength`] when
/// `data` is not `size * count` bytes long.
pub fn write_io_in(run: &mut [u8], data: &[u8]) -> Result<(), KvmError> {
    let header = run
        .first_chunk::<{ abi::RUN_HEADER_LEN }>()
        .ok_or(KvmError::RunAreaOutOfBounds)?;
    let expected = usize::from(abi::read_u8(header, abi::IO_SIZE))
        // `u32` widens to `usize` losslessly, and the product fits in `usize` for any `kvm_run`.
        * (abi::read_u32(header, abi::IO_COUNT) as usize);
    if data.len() != expected {
        return Err(KvmError::IoInLength {
            expected,
            found: data.len(),
        });
    }
    // `u64` narrows to `usize` losslessly on the 64-bit hosts asserted above.
    let offset = abi::read_u64(header, abi::IO_DATA_OFFSET) as usize;
    run.get_mut(offset..)
        .and_then(|rest| rest.get_mut(..data.len()))
        .ok_or(KvmError::RunAreaOutOfBounds)?
        .copy_from_slice(data);
    Ok(())
}

/// Decodes the exit that `KVM_RUN` left in a `kvm_run` area.
///
/// `run` is the mapped run area, or a buffer laid out the same way. The exit fields are read
/// from the header, and an I/O write copies its data from the offset that the kernel reports.
/// An MMIO write copies its data from the 8-byte data field of the header.
///
/// # Errors
///
/// Returns [`KvmError::RunAreaOutOfBounds`] when `run` is shorter than the header, when an
/// I/O write's data does not lie inside `run`, or when an MMIO write reports more bytes than its
/// data field holds.
pub fn decode_exit(run: &[u8]) -> Result<Exit, KvmError> {
    let header = run
        .first_chunk::<{ abi::RUN_HEADER_LEN }>()
        .ok_or(KvmError::RunAreaOutOfBounds)?;
    Ok(match abi::read_u32(header, abi::RUN_EXIT_REASON) {
        abi::EXIT_IO => io_exit(run, header)?,
        abi::EXIT_HLT => Exit::Hlt,
        abi::EXIT_MMIO => mmio_exit(header)?,
        abi::EXIT_SHUTDOWN => Exit::Shutdown,
        abi::EXIT_FAIL_ENTRY => Exit::FailEntry {
            hardware_reason: abi::read_u64(header, abi::UNION_WORD),
        },
        abi::EXIT_INTERNAL_ERROR => Exit::InternalError {
            suberror: abi::read_u32(header, abi::UNION_WORD),
        },
        reason => Exit::Unknown { reason },
    })
}

fn io_exit(run: &[u8], header: &[u8]) -> Result<Exit, KvmError> {
    let port = abi::read_u16(header, abi::IO_PORT);
    let size = abi::read_u8(header, abi::IO_SIZE);
    let count = abi::read_u32(header, abi::IO_COUNT);
    if abi::read_u8(header, abi::IO_DIRECTION) == abi::IO_DIRECTION_IN {
        return Ok(Exit::IoIn { port, size, count });
    }
    // `u32` widens to `usize` losslessly, and the product fits in `usize` for any `kvm_run`.
    let len = usize::from(size) * (count as usize);
    // `u64` narrows to `usize` losslessly on the 64-bit hosts asserted above.
    let offset = abi::read_u64(header, abi::IO_DATA_OFFSET) as usize;
    let data = run
        .get(offset..)
        .and_then(|rest| rest.get(..len))
        .ok_or(KvmError::RunAreaOutOfBounds)?;
    Ok(Exit::IoOut {
        port,
        size,
        data: data.to_vec(),
    })
}

fn mmio_exit(header: &[u8]) -> Result<Exit, KvmError> {
    let address = abi::read_u64(header, abi::MMIO_PHYS_ADDR);
    let len = abi::read_u32(header, abi::MMIO_LEN);
    if abi::read_u8(header, abi::MMIO_IS_WRITE) == 0 {
        return Ok(Exit::MmioRead { address, len });
    }
    // `u32` widens to `usize` losslessly on the 64-bit hosts asserted above.
    let data = header[abi::MMIO_DATA..abi::MMIO_DATA + abi::MMIO_DATA_CAPACITY]
        .get(..len as usize)
        .ok_or(KvmError::RunAreaOutOfBounds)?;
    Ok(Exit::MmioWrite {
        address,
        data: data.to_vec(),
    })
}

/// The KVM request that failed, reported in [`KvmError::Ioctl`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// `KVM_GET_API_VERSION`.
    ApiVersion,
    /// `KVM_CREATE_VM`.
    CreateVm,
    /// `KVM_GET_VCPU_MMAP_SIZE`.
    VcpuMmapSize,
    /// `KVM_CREATE_IRQCHIP`.
    CreateIrqchip,
    /// `KVM_CREATE_VCPU`.
    CreateVcpu,
    /// `KVM_SET_USER_MEMORY_REGION`.
    SetUserMemoryRegion,
    /// `KVM_RUN`.
    Run,
    /// `KVM_GET_REGS`.
    GetRegs,
    /// `KVM_SET_REGS`.
    SetRegs,
    /// `KVM_GET_SREGS`.
    GetSregs,
    /// `KVM_SET_SREGS`.
    SetSregs,
    /// `KVM_INTERRUPT`.
    Interrupt,
}

/// Errors from the KVM wrapper.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KvmError {
    /// `/dev/kvm` could not be opened.
    #[error("could not open {KVM_DEVICE}")]
    Open(#[source] io::Error),
    /// The kernel reports an API version other than the one this wrapper implements.
    #[error("KVM API version {found} is not the supported version 12")]
    ApiVersion { found: c_int },
    /// A KVM request was refused by the kernel.
    #[error("KVM {request:?} request failed")]
    Ioctl {
        request: Request,
        #[source]
        source: io::Error,
    },
    /// The host could not map `len` bytes of memory.
    #[error("could not map {len} bytes of host memory")]
    Map {
        len: usize,
        #[source]
        source: io::Error,
    },
    /// The guest range `[start, start + len)` is not inside one memory slot.
    #[error("guest range at {start:#x} with length {len} is not inside one memory slot")]
    GuestRange { start: u64, len: usize },
    /// The kernel reported a run area or exit data outside the mapped `kvm_run` area, or more
    /// MMIO data than the exit's 8-byte data field holds.
    #[error("KVM run area is too small for the exit data it reports")]
    RunAreaOutOfBounds,
    /// The data for a pending port read is `found` bytes long, but the access needs `expected`.
    #[error("port read needs {expected} bytes of data, but {found} were supplied")]
    IoInLength { expected: usize, found: usize },
}

/// Checks that the API version reported by the kernel is the one this wrapper implements.
///
/// # Errors
///
/// Returns [`KvmError::ApiVersion`] when `found` is not the supported version.
pub fn check_api_version(found: c_int) -> Result<(), KvmError> {
    if found == abi::API_VERSION {
        Ok(())
    } else {
        Err(KvmError::ApiVersion { found })
    }
}

fn ioctl_result<T>(request: Request, result: io::Result<T>) -> Result<T, KvmError> {
    result.map_err(|source| KvmError::Ioctl { request, source })
}
