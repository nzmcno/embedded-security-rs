//! Errors of the packet framing.

use core::fmt;

/// Why a payload is not a RADIUS packet that can be read.
///
/// Holds lengths and offsets only, never packet bytes. The one exception is the
/// value of the length field of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Fewer bytes than the header has.
    TooShort {
        /// Bytes supplied.
        available: usize,
    },
    /// The length field is smaller than the header (RFC 2865 section 3).
    LengthTooSmall {
        /// Value of the length field.
        length: u16,
    },
    /// The length field is larger than the input. Either the packet is damaged
    /// or the capture is cut.
    LengthExceedsInput {
        /// Value of the length field.
        length: u16,
        /// Bytes supplied.
        available: usize,
    },
    /// One byte is left where an attribute needs at least two.
    AttributeTruncated {
        /// Offset of the attribute in the packet.
        offset: usize,
    },
    /// The length of an attribute is 0 or 1.
    AttributeLength {
        /// Offset of the attribute in the packet.
        offset: usize,
    },
    /// An attribute reaches beyond the end of the packet.
    AttributeExceedsPacket {
        /// Offset of the attribute in the packet.
        offset: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort { available } => {
                write!(f, "{available} bytes are too few for a RADIUS header")
            }
            Self::LengthTooSmall { length } => {
                write!(f, "length field {length} is smaller than the header")
            }
            Self::LengthExceedsInput { length, available } => {
                write!(f, "length field {length} exceeds the {available} bytes supplied")
            }
            Self::AttributeTruncated { offset } => {
                write!(f, "attribute at offset {offset} has no length byte")
            }
            Self::AttributeLength { offset } => {
                write!(f, "attribute at offset {offset} has a length below 2")
            }
            Self::AttributeExceedsPacket { offset } => {
                write!(f, "attribute at offset {offset} reaches beyond the packet")
            }
        }
    }
}

impl core::error::Error for Error {}
