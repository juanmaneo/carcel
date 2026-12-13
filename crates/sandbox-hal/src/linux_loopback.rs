//! Brings up the loopback interface of the calling network namespace. A new namespace starts with
//! `lo` down and without an address. rustix reads interface names and indexes but cannot set
//! interface flags, so the flag change is one `ioctl(2)` call made here.

#![allow(unsafe_code)] // Sets the interface flags with SIOCSIFFLAGS; see the SAFETY comments below.

use rustix::net::{AddressFamily, SocketType, socket};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

/// Name of the loopback interface, which every network namespace creates.
const LOOPBACK: &str = "lo";

/// `IFF_UP` as the `short` that `ifru_flags` holds. The flag is 1, so the narrowing is lossless.
const IFF_UP: libc::c_short = libc::IFF_UP as libc::c_short;

/// Sets `IFF_UP` on the loopback interface of the calling network namespace and keeps its other
/// flags.
///
/// The kernel checks `CAP_NET_ADMIN` in the user namespace that owns the network namespace. The
/// launcher holds that capability in the namespaces it creates. A process outside them does not,
/// so the call fails with `EPERM` in the host network namespace.
///
/// # Errors
///
/// Returns the OS error when the control socket cannot be created, when the flags cannot be read,
/// and when the kernel rejects the new flags.
pub fn bring_up_loopback() -> io::Result<()> {
    let control = socket(AddressFamily::INET, SocketType::DGRAM, None).map_err(io::Error::from)?;
    let mut request = loopback_request();
    interface_request(&control, libc::SIOCGIFFLAGS, &mut request).and_then(|()| {
        // SAFETY: SIOCGIFFLAGS just succeeded, and it writes the flags member of the union, so
        // that member is the active one and reading it is valid.
        let flags = unsafe { request.ifr_ifru.ifru_flags };
        request.ifr_ifru.ifru_flags = flags | IFF_UP;
        interface_request(&control, libc::SIOCSIFFLAGS, &mut request)
    })
}

/// The `ifreq` that names the loopback interface. Every other byte is zero, so the kernel reads no
/// uninitialized memory.
fn loopback_request() -> libc::ifreq {
    // SAFETY: `ifreq` is plain C data: integers, a character array, a socket address, and a
    // pointer. An all-zero byte pattern is a valid value of each of them.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(LOOPBACK.bytes()) {
        *slot = libc::c_char::from_ne_bytes([byte]);
    }
    request
}

/// Runs one interface `ioctl(2)` on `request`. SIOCGIFFLAGS writes the flags into it, and
/// SIOCSIFFLAGS reads them from it.
fn interface_request(
    control: &OwnedFd,
    operation: libc::Ioctl,
    request: &mut libc::ifreq,
) -> io::Result<()> {
    // SAFETY: `control` is an open socket that outlives the call. `request` is a live, fully
    // initialized `ifreq` that the kernel reads, and for SIOCGIFFLAGS writes only its flags member,
    // for the duration of the call. `operation` is one of the two interface-flag requests, which
    // both take a pointer to `ifreq`.
    let result =
        unsafe { libc::ioctl(control.as_raw_fd(), operation, std::ptr::from_mut(request)) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
