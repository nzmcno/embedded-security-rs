use core::fmt;

use crate::descriptor::DescriptorType;

/// Errors returned by the parsing functions of this crate.
///
/// The `audit_*` functions return an `Error` only when the input cannot be
/// interpreted at all; every other problem is reported as a
/// [`Finding`](crate::Finding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a fixed-size structure could be read.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// `bDescriptorType` differs from the type the caller asked to parse.
    WrongDescriptorType {
        /// Expected `bDescriptorType` code.
        expected: u8,
        /// Code found in the input.
        found: u8,
    },
    /// A descriptor declares `bLength < 2`, which cannot hold its own header
    /// (USB 2.0 §9.5); walking cannot continue past it.
    LengthTooSmall {
        /// Byte offset of the descriptor in the walked input.
        offset: usize,
        /// Declared `bLength`.
        length: u8,
    },
    /// A descriptor's `bLength` runs past the end of the input.
    Overrun {
        /// Byte offset of the descriptor in the walked input.
        offset: usize,
        /// Declared `bLength`.
        length: u8,
        /// Bytes remaining from `offset` to the end of the input.
        available: usize,
    },
    /// A descriptor is shorter than the minimum size of its typed view.
    TooShortForType {
        /// Descriptor type.
        descriptor_type: DescriptorType,
        /// Declared `bLength`.
        length: u8,
        /// Minimum length required by the typed view.
        minimum: u8,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: needed {needed} bytes, {available} available")
            }
            Self::WrongDescriptorType { expected, found } => write!(
                f,
                "wrong descriptor type: expected {expected:#04x}, found {found:#04x}"
            ),
            Self::LengthTooSmall { offset, length } => {
                write!(f, "descriptor at offset {offset} has bLength {length} (< 2)")
            }
            Self::Overrun {
                offset,
                length,
                available,
            } => write!(
                f,
                "descriptor at offset {offset} has bLength {length} but only {available} bytes remain"
            ),
            Self::TooShortForType {
                descriptor_type,
                length,
                minimum,
            } => write!(
                f,
                "{descriptor_type:?} descriptor has bLength {length}, minimum is {minimum}"
            ),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_mentions_values() {
        let text = Error::Truncated {
            needed: 18,
            available: 3,
        }
        .to_string();
        assert!(text.starts_with("input truncated"));
        assert!(text.contains("18"));
        assert!(text.contains('3'));
    }

    #[test]
    fn display_wrong_type_uses_hex() {
        let text = Error::WrongDescriptorType {
            expected: 1,
            found: 2,
        }
        .to_string();
        assert!(text.contains("0x01"));
        assert!(text.contains("0x02"));
    }
}
