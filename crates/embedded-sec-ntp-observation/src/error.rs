//! Typed errors.

use core::fmt;

/// Errors from [`crate::NtpMessage::parse`]. Everything else is a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Fewer octets than the header for the packet's mode requires
    /// (48 for modes 0–5, 12 for mode 6, 8 for mode 7, 1 to read the mode).
    Truncated {
        /// Octets required.
        needed: usize,
        /// Octets supplied.
        got: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, got } => {
                write!(f, "packet truncated: need {needed} octets, got {got}")
            }
        }
    }
}

impl core::error::Error for Error {}
