//! Error types.

use core::fmt;

use crate::AdType;

/// Structural error found while iterating AD structures.
///
/// Offsets are octet offsets into the payload passed to [`crate::iter_ad`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseError {
    /// A non-zero Length octet is the last octet of the payload, so not even
    /// the AD type octet is present.
    Truncated {
        /// Offset of the Length octet.
        offset: usize,
    },
    /// The Length octet declares more octets than remain in the payload.
    LengthOverrun {
        /// Offset of the Length octet.
        offset: usize,
        /// Declared Length (AD type plus data).
        declared: u8,
        /// Octets actually available after the Length octet (always less than
        /// `declared` and greater than zero).
        available: usize,
    },
}

impl ParseError {
    /// Offset of the offending Length octet.
    #[must_use]
    pub const fn offset(&self) -> usize {
        match *self {
            Self::Truncated { offset } | Self::LengthOverrun { offset, .. } => offset,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated { offset } => {
                write!(f, "AD structure truncated after length octet at offset {offset}")
            }
            Self::LengthOverrun {
                offset,
                declared,
                available,
            } => write!(
                f,
                "AD structure at offset {offset} declares {declared} octets but only {available} remain"
            ),
        }
    }
}

impl core::error::Error for ParseError {}

/// Error decoding the data of a single, structurally complete AD structure
/// into a typed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeError {
    /// The data length must be exactly `expected` octets for this type.
    WrongLength {
        /// AD type being decoded.
        ad_type: AdType,
        /// Observed data length (excluding the AD type octet).
        len: usize,
        /// Required data length.
        expected: usize,
    },
    /// The data is shorter than the minimum for this type.
    TooShort {
        /// AD type being decoded.
        ad_type: AdType,
        /// Observed data length.
        len: usize,
        /// Minimum data length.
        min: usize,
    },
    /// The data length is not a whole number of fixed-size elements (UUID
    /// lists, address lists).
    NotMultiple {
        /// AD type being decoded.
        ad_type: AdType,
        /// Observed data length.
        len: usize,
        /// Element size in octets.
        element: usize,
    },
    /// A text field is not valid UTF-8.
    InvalidUtf8 {
        /// AD type being decoded.
        ad_type: AdType,
        /// Number of leading octets that are valid UTF-8.
        valid_up_to: usize,
    },
}

impl DecodeError {
    /// AD type the error refers to.
    #[must_use]
    pub const fn ad_type(&self) -> AdType {
        match *self {
            Self::WrongLength { ad_type, .. }
            | Self::TooShort { ad_type, .. }
            | Self::NotMultiple { ad_type, .. }
            | Self::InvalidUtf8 { ad_type, .. } => ad_type,
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::WrongLength {
                ad_type,
                len,
                expected,
            } => write!(f, "{ad_type}: data length {len}, expected {expected}"),
            Self::TooShort { ad_type, len, min } => {
                write!(f, "{ad_type}: data length {len}, minimum {min}")
            }
            Self::NotMultiple {
                ad_type,
                len,
                element,
            } => write!(
                f,
                "{ad_type}: data length {len} is not a multiple of {element}"
            ),
            Self::InvalidUtf8 {
                ad_type,
                valid_up_to,
            } => write!(f, "{ad_type}: invalid UTF-8 after {valid_up_to} octets"),
        }
    }
}

impl core::error::Error for DecodeError {}
