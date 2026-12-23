//! Crate error type.

use core::fmt;

/// Errors returned by [`crate::inspect()`].
///
/// Only an input too short to tell whether a dump exists is an error. Every other defect is
/// reported as a [`crate::Finding`], so that a damaged dump is never mistaken for no dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input (or the stated partition) is shorter than the two words every header starts
    /// with.
    Truncated {
        /// Minimum number of bytes required.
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
        let error = Error::Truncated {
            needed: 8,
            actual: 3,
        };
        assert_eq!(error.to_string(), "input truncated: need 8 bytes, got 3");
    }

    #[test]
    fn implements_core_error() {
        fn takes_error<E: core::error::Error>(_: &E) {}
        takes_error(&Error::Truncated {
            needed: 8,
            actual: 0,
        });
    }
}
