//! Error type.

use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A UID must be 4, 7 or 10 bytes long.
    InvalidUidLength {
        /// The supplied length.
        len: usize,
    },
    /// A cascade level is exactly 5 bytes (4 UID CLn bytes + BCC).
    InvalidCascadeLevelLength {
        /// The supplied length.
        len: usize,
    },
    /// Between 1 and 3 cascade levels are required.
    InvalidCascadeLevelCount {
        /// The supplied count.
        count: usize,
    },
    /// A non-final cascade level does not start with the cascade tag 0x88.
    CascadeTagMissing {
        /// Cascade level (1-based).
        level: u8,
    },
    /// The ATS input is empty.
    AtsEmpty,
    /// The ATS length byte TL is zero.
    AtsLengthZero,
    /// TL announces more bytes than supplied.
    AtsTruncated {
        /// TL value.
        declared: u8,
        /// Bytes supplied.
        available: usize,
    },
    /// T0 announces an interface byte (TA1/TB1/TC1) that TL does not cover.
    AtsInterfaceByteMissing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUidLength { len } => write!(f, "UID length {len} is not 4, 7 or 10"),
            Self::InvalidCascadeLevelLength { len } => {
                write!(f, "cascade level length {len} is not 5")
            }
            Self::InvalidCascadeLevelCount { count } => {
                write!(f, "{count} cascade levels supplied, expected 1 to 3")
            }
            Self::CascadeTagMissing { level } => {
                write!(f, "cascade level {level} lacks the cascade tag")
            }
            Self::AtsEmpty => f.write_str("ATS is empty"),
            Self::AtsLengthZero => f.write_str("ATS length byte is zero"),
            Self::AtsTruncated {
                declared,
                available,
            } => write!(f, "ATS declares {declared} bytes, {available} supplied"),
            Self::AtsInterfaceByteMissing => f.write_str("ATS interface byte missing"),
        }
    }
}

impl core::error::Error for Error {}
