//! Crate error type.

use core::fmt;

/// Errors returned by [`crate::inspect_image`].
///
/// Only input that contradicts the stated layout is an error. Damage is a [`crate::Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The stated environment size cannot hold a header and one entry.
    SizeTooSmall {
        /// Stated size.
        size: usize,
        /// Smallest accepted size.
        minimum: usize,
    },
    /// A copy is shorter than the stated size, or than the smallest accepted size.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes supplied.
        actual: usize,
    },
    /// A second copy was supplied although the layout says that there is only one.
    LayoutConflict,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeTooSmall { size, minimum } => {
                write!(f, "environment size {size} is below the minimum of {minimum} bytes")
            }
            Self::Truncated { needed, actual } => {
                write!(f, "input truncated: need {needed} bytes, got {actual}")
            }
            Self::LayoutConflict => {
                f.write_str("second copy supplied for a layout stated as not redundant")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_names_the_lengths() {
        let error = Error::Truncated {
            needed: 8192,
            actual: 3,
        };
        assert_eq!(error.to_string(), "input truncated: need 8192 bytes, got 3");
        let error = Error::SizeTooSmall { size: 4, minimum: 8 };
        assert_eq!(
            error.to_string(),
            "environment size 4 is below the minimum of 8 bytes"
        );
        assert!(Error::LayoutConflict.to_string().contains("not redundant"));
    }

    #[test]
    fn implements_core_error() {
        fn takes_error<E: core::error::Error>(_: &E) {}
        takes_error(&Error::LayoutConflict);
    }
}
