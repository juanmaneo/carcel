//! Linux `close_range(2)`. Neither `libc` nor `rustix` 1.1.6 exposes it safely, so the raw
//! syscall is used here.

#![allow(unsafe_code)] // Sole raw syscall in the workspace; see the SAFETY comment below.

use std::io;

/// Marks every descriptor above stderr close-on-exec in the calling process.
///
/// Descriptors stay open for the caller, so Rust-owned handles remain valid. They are closed
/// when the next `exec` happens, which keeps them away from the guest. Descriptors 0 to 2 are
/// left alone for the guest's stdio.
///
/// # Errors
///
/// Returns the OS error when the kernel rejects `close_range(2)`, which happens on kernels older
/// than 5.11 (where `CLOSE_RANGE_CLOEXEC` was added). The caller must not start the guest then.
pub fn close_inherited_descriptors() -> io::Result<()> {
    const FIRST_NON_STDIO_FD: libc::c_uint = 3;
    // SAFETY: `close_range(first, last, flags)` takes three integers and reads or writes no
    // memory through them. It only changes the close-on-exec flag of descriptors in the calling
    // process, and the kernel validates the range. Closing is not done here, so no descriptor
    // owned by the process is invalidated.
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST_NON_STDIO_FD,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
