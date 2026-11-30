//! Versioned, host-neutral services exposed to the single guest application.
//!
//! This is a Rust source API, not a stable Rust binary ABI or a C function table.
//! It keeps the libc-inspired service boundary small and independent of the VMM.

pub const GUEST_ABI_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitStatus(pub i32);

impl ExitStatus {
    pub const SUCCESS: Self = Self(0);

    pub const fn failure(code: i32) -> Self {
        Self(code)
    }
}

/// Minimal application-facing ABI for the first kernel milestone.
///
/// Device discovery and host-specific details stay behind the platform adapter.
pub trait GuestAbi {
    type Error;

    const VERSION: u16 = GUEST_ABI_VERSION;

    fn console_write(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    fn monotonic_time_ns(&self) -> u64;
    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), Self::Error>;
}
