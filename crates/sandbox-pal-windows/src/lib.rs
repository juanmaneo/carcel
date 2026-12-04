//! Windows PAL: `std` filesystem operations that refuse reparse points on every use, and `std` TCP
//! streams for sockets.
//!
//! On Windows the PAL is backed by the `native` module. On every other host the same public
//! types exist, but constructing the PAL and every operation fail with
//! `io::ErrorKind::Unsupported`, so the crate builds everywhere and the Linux coverage gate
//! exercises that fail-closed path.

#[cfg(windows)]
mod native;
#[cfg(windows)]
pub use native::{WindowsDir, WindowsFile, WindowsPal, WindowsSocket};

#[cfg(not(windows))]
mod fail_closed;
#[cfg(not(windows))]
pub use fail_closed::{WindowsDir, WindowsFile, WindowsPal, WindowsSocket};
