//! Crate error type.

use core::fmt;

/// Errors returned by this crate.
///
/// Only structural problems that prevent decoding are errors. Everything about the
/// *content* of an OTA data partition (erased, corrupt, rejected entries) is reported as
/// data ([`crate::EntryCondition`], [`crate::Posture`]) or as [`crate::Finding`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete structure was read.
    Truncated {
        /// Minimum number of bytes required.
        needed: usize,
        /// Number of bytes supplied.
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
        let e = Error::Truncated {
            needed: 8192,
            actual: 31,
        };
        assert_eq!(e.to_string(), "input truncated: need 8192 bytes, got 31");
    }

    #[test]
    fn implements_core_error() {
        fn takes_error<E: core::error::Error>(_: &E) {}
        takes_error(&Error::Truncated {
            needed: 1,
            actual: 0,
        });
    }
}
