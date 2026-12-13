//! Host primitives that have no safe wrapper in the pinned dependencies.
//!
//! This is the only crate in the workspace allowed to contain `unsafe`. Each unsafe block is
//! confined to one module per host call and documented with a `// SAFETY:` comment.

pub mod hypervisor;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
mod linux_loopback;

#[cfg(target_os = "linux")]
mod linux_seccomp;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kvm;

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
mod macos_x86_64;

#[cfg(target_os = "linux")]
pub use linux::close_inherited_descriptors;

#[cfg(target_os = "linux")]
pub use linux_loopback::bring_up_loopback;

#[cfg(target_os = "linux")]
pub use linux_seccomp::{
    Syscall, TIOCSTI, deny_child_process_creation, deny_ioctl, deny_namespace_creation,
    deny_syscalls,
};

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
pub use macos_x86_64::{TeardownError, Vcpu, Vm};
