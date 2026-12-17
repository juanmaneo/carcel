//! Validated local file permissions, independent of the host policy crates.
//!
//! Only the low nine POSIX permission bits are stored. There are no users, groups, file-type
//! bits, special bits, or symbolic chmod parsing. Keeping this small type local avoids coupling
//! the no-allocation guest primitives to `sandbox-perm` and its host policy dependencies.

/// A permission mask in `0o000..=0o777`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileMode(u16);

/// A mode contains file-type, special, or other unsupported bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("file mode contains bits outside 0o777")]
pub struct FileModeError;

impl FileMode {
    /// The default mode for a writable RAM file: owner read/write, group/other read.
    pub const DEFAULT: Self = Self(0o644);

    /// Validate a numeric permission mask without silently discarding bits.
    ///
    /// # Errors
    ///
    /// Returns [`FileModeError`] if any bit outside `0o777` is set.
    pub const fn new(bits: u16) -> Result<Self, FileModeError> {
        if bits > 0o777 {
            Err(FileModeError)
        } else {
            Ok(Self(bits))
        }
    }

    /// Return the validated permission bits without file-type bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }
}
