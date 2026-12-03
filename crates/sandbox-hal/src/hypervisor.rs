//! Portable, safe part of the Hypervisor.framework binding.
//!
//! The values come from the macOS 10.15 SDK headers `hv_error.h` and `hv_arch_x86.h`.
//! `hv_return_t` is a `mach_error_t` (`int`); the codes are `err_local | err_sub(0xba5) | n`.
//! Keeping the mapping here lets it be tested on every host.

use std::fmt;

const HV_ERROR: u32 = 0xfae9_4001;
const HV_BUSY: u32 = 0xfae9_4002;
const HV_BAD_ARGUMENT: u32 = 0xfae9_4003;
const HV_NO_RESOURCES: u32 = 0xfae9_4005;
const HV_NO_DEVICE: u32 = 0xfae9_4006;
const HV_UNSUPPORTED: u32 = 0xfae9_400f;

/// A non-success `hv_return_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvError {
    /// `HV_ERROR`: unspecified failure.
    Error,
    /// `HV_BUSY`: the resource is in use.
    Busy,
    /// `HV_BAD_ARGUMENT`: the framework rejected an argument.
    BadArgument,
    /// `HV_NO_RESOURCES`: out of resources.
    NoResources,
    /// `HV_NO_DEVICE`: no hypervisor device is available.
    NoDevice,
    /// `HV_UNSUPPORTED`: the host does not support the operation.
    Unsupported,
    /// A code the pinned headers do not define; kept verbatim.
    Unknown(i32),
}

impl fmt::Display for HvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error => f.write_str("hypervisor error (HV_ERROR)"),
            Self::Busy => f.write_str("hypervisor resource busy (HV_BUSY)"),
            Self::BadArgument => f.write_str("hypervisor bad argument (HV_BAD_ARGUMENT)"),
            Self::NoResources => f.write_str("hypervisor out of resources (HV_NO_RESOURCES)"),
            Self::NoDevice => f.write_str("hypervisor device unavailable (HV_NO_DEVICE)"),
            Self::Unsupported => f.write_str("hypervisor operation unsupported (HV_UNSUPPORTED)"),
            Self::Unknown(code) => write!(
                f,
                "unknown hypervisor status {:#010x}",
                code.cast_unsigned()
            ),
        }
    }
}

impl std::error::Error for HvError {}

/// Converts a raw `hv_return_t` into a typed result.
///
/// # Errors
///
/// Returns the matching [`HvError`] for every non-zero status.
pub fn check_status(code: i32) -> Result<(), HvError> {
    match code.cast_unsigned() {
        0 => Ok(()),
        HV_ERROR => Err(HvError::Error),
        HV_BUSY => Err(HvError::Busy),
        HV_BAD_ARGUMENT => Err(HvError::BadArgument),
        HV_NO_RESOURCES => Err(HvError::NoResources),
        HV_NO_DEVICE => Err(HvError::NoDevice),
        HV_UNSUPPORTED => Err(HvError::Unsupported),
        _ => Err(HvError::Unknown(code)),
    }
}

/// x86 register IDs, in the order of `hv_x86_reg_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Register {
    Rip,
    Rflags,
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsi,
    Rdi,
    Rsp,
    Rbp,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    Cs,
    Ss,
    Ds,
    Es,
    Fs,
    Gs,
    IdtBase,
    IdtLimit,
    GdtBase,
    GdtLimit,
    Ldtr,
    LdtBase,
    LdtLimit,
    LdtAr,
    Tr,
    TssBase,
    TssLimit,
    TssAr,
    Cr0,
    Cr1,
    Cr2,
    Cr3,
    Cr4,
    Dr0,
    Dr1,
    Dr2,
    Dr3,
    Dr4,
    Dr5,
    Dr6,
    Dr7,
    Tpr,
    Xcr0,
}

impl Register {
    /// The `hv_x86_reg_t` value passed to the framework.
    #[must_use]
    pub const fn id(self) -> u32 {
        self as u32
    }
}
