//! Crate error type.

use core::fmt;

/// Error returned by [`crate::inspect()`].
///
/// Only an input too short for an image header is an error. Every other defect is reported as a
/// [`crate::Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input, or the stated slot, ends before the 32 header bytes do.
    Truncated {
        /// Minimum number of bytes required, including the stated image offset.
        needed: usize,
        /// Number of bytes usable.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, actual } => {
                write!(f, "input truncated: need {needed} bytes, got {actual}")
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
    fn display_names_both_lengths() {
        fn takes_error<E: core::error::Error>(_: &E) {}
        let error = Error::Truncated {
            needed: 32,
            actual: 3,
        };
        takes_error(&error);
        assert_eq!(error.to_string(), "input truncated: need 32 bytes, got 3");
    }
}
