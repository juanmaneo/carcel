//! Raw KVM ioctl and mmap calls: the only `unsafe` code in the KVM wrapper.
//!
//! Each request is a typed call whose ioctl number is derived from the Rust type it moves, so
//! the kernel's view of the argument size cannot drift from the layout passed to it.

#![allow(unsafe_code)] // The kernel ABI is reachable only through ioctl(2) and mmap(2); see below.

use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;
use std::slice;

use rustix::ioctl::{self, Ioctl, IoctlOutput, Opcode};
use rustix::mm::{self, MapFlags, ProtFlags};

use super::abi::KVMIO;

/// An ioctl whose argument is an integer value rather than a pointer.
struct IntegerCall {
    opcode: Opcode,
    arg: usize,
}

// SAFETY: The requests built on this type (`KVM_GET_API_VERSION`, `KVM_CREATE_VM`,
// `KVM_CREATE_VCPU`, `KVM_CREATE_IRQCHIP`, `KVM_GET_VCPU_MMAP_SIZE`, `KVM_RUN`) take their
// argument by value. The kernel never dereferences it, so the pointer made from `arg` is never
// accessed and has no provenance.
unsafe impl Ioctl for IntegerCall {
    type Output = IoctlOutput;

    const IS_MUTATING: bool = false;

    fn opcode(&self) -> Opcode {
        self.opcode
    }

    fn as_ptr(&mut self) -> *mut c_void {
        ptr::without_provenance_mut(self.arg)
    }

    unsafe fn output_from_ptr(
        out: IoctlOutput,
        _extract: *mut c_void,
    ) -> rustix::io::Result<Self::Output> {
        Ok(out)
    }
}

/// A `_IOR` request: the kernel writes a `T` into the value owned by this call.
struct ReadCall<T> {
    opcode: Opcode,
    value: T,
}

// SAFETY: The requests built on this type (`KVM_GET_REGS`, `KVM_GET_SREGS`) fill exactly
// `size_of::<T>()` bytes at the pointer, which `opcode::read::<T>` encodes. `T` is a
// `#[repr(C)]` structure of integers with no invalid bit patterns, and `value` is initialized,
// so the pointer addresses a live `T` for the whole call.
unsafe impl<T: Default> Ioctl for ReadCall<T> {
    type Output = T;

    const IS_MUTATING: bool = true;

    fn opcode(&self) -> Opcode {
        self.opcode
    }

    fn as_ptr(&mut self) -> *mut c_void {
        ptr::from_mut(&mut self.value).cast()
    }

    unsafe fn output_from_ptr(_out: IoctlOutput, extract: *mut c_void) -> rustix::io::Result<T> {
        // SAFETY: rustix passes the pointer returned by `as_ptr` for this same call, which points
        // at the `value` field of the `ReadCall` that the kernel has just filled. `T` is a plain
        // integer structure, so reading the bytes back produces a valid value.
        Ok(unsafe { extract.cast::<T>().read() })
    }
}

/// A `_IOW` request: the kernel reads a `T` from the value owned by this call.
struct WriteCall<T> {
    opcode: Opcode,
    value: T,
}

// SAFETY: The requests built on this type (`KVM_SET_USER_MEMORY_REGION`, `KVM_SET_REGS`,
// `KVM_SET_SREGS`, `KVM_INTERRUPT`) only read `size_of::<T>()` bytes at the pointer, which
// `opcode::write::<T>` encodes. `value` is a live, initialized `T` owned by this call for its
// duration.
unsafe impl<T> Ioctl for WriteCall<T> {
    type Output = ();

    const IS_MUTATING: bool = false;

    fn opcode(&self) -> Opcode {
        self.opcode
    }

    fn as_ptr(&mut self) -> *mut c_void {
        ptr::from_mut(&mut self.value).cast()
    }

    unsafe fn output_from_ptr(_out: IoctlOutput, _extract: *mut c_void) -> rustix::io::Result<()> {
        Ok(())
    }
}

fn perform<I: Ioctl>(fd: BorrowedFd<'_>, request: I) -> io::Result<I::Output> {
    // SAFETY: `request` is built only by the `call_*` functions below. Each call type's
    // `unsafe impl Ioctl` states the argument layout and direction that its kernel request
    // expects, and the kernel rejects a request sent to the wrong kind of descriptor with an
    // error rather than accessing memory. `fd` is a live borrowed descriptor for this call.
    unsafe { ioctl::ioctl(fd, request) }.map_err(io::Error::from)
}

/// Issues a request that takes no argument or an integer argument, and returns its result.
pub(super) fn call_none(fd: BorrowedFd<'_>, number: u8, arg: usize) -> io::Result<c_int> {
    perform(
        fd,
        IntegerCall {
            opcode: ioctl::opcode::none(KVMIO, number),
            arg,
        },
    )
}

/// Issues a request that writes a `T` into the caller's memory, and returns that `T`.
pub(super) fn call_read<T: Default>(fd: BorrowedFd<'_>, number: u8) -> io::Result<T> {
    perform(
        fd,
        ReadCall {
            opcode: ioctl::opcode::read::<T>(KVMIO, number),
            value: T::default(),
        },
    )
}

/// Issues a request that reads the given `value` from the caller.
pub(super) fn call_write<T>(fd: BorrowedFd<'_>, number: u8, value: T) -> io::Result<()> {
    perform(
        fd,
        WriteCall {
            opcode: ioctl::opcode::write::<T>(KVMIO, number),
            value,
        },
    )
}

/// Takes ownership of a descriptor returned by `KVM_CREATE_VM` or `KVM_CREATE_VCPU`.
pub(super) fn adopt_fd(raw: c_int) -> OwnedFd {
    // SAFETY: `raw` comes from one of the two creation requests, which return a new descriptor
    // that only the caller holds. rustix converts negative ioctl results to errors, so `raw` is
    // non-negative and is not shared with any other owner. Ownership moves into the returned
    // `OwnedFd`, which closes it exactly once when dropped.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

/// A page-aligned host mapping, unmapped when dropped.
#[derive(Debug)]
pub(super) struct Mapping {
    ptr: *mut u8,
    len: usize,
}

impl Mapping {
    /// Maps `len` bytes of zeroed, private, read-write host memory.
    pub(super) fn anonymous(len: usize) -> io::Result<Self> {
        // SAFETY: A null hint with a private anonymous mapping asks the kernel for fresh zeroed
        // pages that no Rust reference aliases. The kernel rejects a zero or oversized length
        // with an error and maps nothing.
        let ptr = unsafe {
            mm::mmap_anonymous(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }?;
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    /// Maps the first `len` bytes of a vCPU descriptor, which holds its `kvm_run` area.
    pub(super) fn shared(fd: BorrowedFd<'_>, len: usize) -> io::Result<Self> {
        // SAFETY: KVM maps the vCPU run area at file offset 0, and `len` is the size that
        // `KVM_GET_VCPU_MMAP_SIZE` reports for this kind of descriptor. The kernel rejects
        // other offsets and lengths. The kernel writes this area only while `KVM_RUN` executes,
        // and `Vcpu::run` takes `&mut self`, so no Rust reference observes that write.
        let ptr = unsafe {
            mm::mmap(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                fd,
                0,
            )
        }?;
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    /// Returns the host address of the first byte, which is what a memory slot records.
    pub(super) fn address(&self) -> u64 {
        // `usize` is 64 bits on every target this module builds for; `kvm.rs` asserts that.
        self.ptr.addr() as u64
    }

    pub(super) fn bytes(&self) -> &[u8] {
        // SAFETY: `ptr` and `len` are the values returned by the mapping call that created this
        // value, and the mapping lives until `drop`, which needs ownership. The returned borrow
        // keeps `self` alive. The kernel writes only during `KVM_RUN` or guest accesses, and
        // neither can overlap a live `&self` borrow because they need `&mut` access to a `Vcpu`
        // or `Vm`.
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: The invariants of `bytes` hold, and `&mut self` makes this the only reference
        // into the mapping for the returned borrow.
        unsafe { slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` are the pair returned by the mapping call that created this
        // value. `drop` runs once, so the range is unmapped once, and no reference into it
        // outlives `self`.
        // `munmap` fails only for arguments that the constructors already accepted, and `drop`
        // has no way to report an error, so the result is discarded.
        let _ = unsafe { mm::munmap(self.ptr.cast(), self.len) };
    }
}
