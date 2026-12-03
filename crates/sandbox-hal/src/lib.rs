//! Host primitives that have no safe wrapper in the pinned dependencies.
//!
//! This is the only crate in the workspace allowed to contain `unsafe`. Each unsafe block is
//! confined to one module per host call and documented with a `// SAFETY:` comment.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::close_inherited_descriptors;
