//! Parse errors.

use core::fmt;

/// Why the input could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the line or packet is complete. More bytes may
    /// complete it.
    Truncated,
    /// A client did not start with `SSH-`. Only servers may send other lines
    /// first.
    NotIdentification,
    /// More than [`MAX_PREAMBLE_LEN`](crate::MAX_PREAMBLE_LEN) bytes precede
    /// the identification string.
    PreambleTooLong,
    /// The identification string is longer than
    /// [`MAX_IDENTIFICATION_LEN`](crate::MAX_IDENTIFICATION_LEN) bytes.
    IdentificationTooLong,
    /// The identification string has no `-` after the protocol version, or
    /// contains a NUL byte.
    MalformedIdentification,
    /// `packet_length` is too small, too large or not aligned to 8 bytes.
    InvalidPacketLength(u32),
    /// `padding_length` is below 4 or leaves no room for a payload.
    InvalidPaddingLength(u8),
    /// The payload is not `SSH_MSG_KEXINIT` but this message number.
    UnexpectedMessage(u8),
    /// A field runs past the end of the message. More bytes do not help.
    FieldOverrun,
    /// The message continues after its last field.
    TrailingData,
    /// A name-list contains an empty name.
    EmptyName,
    /// A name is longer than [`MAX_NAME_LEN`](crate::MAX_NAME_LEN) bytes.
    NameTooLong,
    /// A name contains a byte outside printable US-ASCII.
    InvalidNameByte,
    /// A name-list has more than [`MAX_NAMES`](crate::MAX_NAMES) names.
    TooManyNames,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidPacketLength(length) => {
                return write!(f, "invalid packet length {length}");
            }
            Self::InvalidPaddingLength(length) => {
                return write!(f, "invalid padding length {length}");
            }
            Self::UnexpectedMessage(number) => {
                return write!(f, "expected a kexinit message, found message number {number}");
            }
            Self::Truncated => "input truncated",
            Self::NotIdentification => "client data does not start with an identification string",
            Self::PreambleTooLong => "too much data before the identification string",
            Self::IdentificationTooLong => "identification string too long",
            Self::MalformedIdentification => "malformed identification string",
            Self::FieldOverrun => "field runs past the end of the message",
            Self::TrailingData => "data after the last field of the message",
            Self::EmptyName => "empty name in a name-list",
            Self::NameTooLong => "name in a name-list too long",
            Self::InvalidNameByte => "name in a name-list is not printable ascii",
            Self::TooManyNames => "too many names in a name-list",
        };
        f.write_str(text)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_carries_the_value() {
        assert_eq!(
            Error::InvalidPacketLength(7).to_string(),
            "invalid packet length 7"
        );
        assert_eq!(
            Error::UnexpectedMessage(2).to_string(),
            "expected a kexinit message, found message number 2"
        );
        assert_eq!(Error::Truncated.to_string(), "input truncated");
    }
}
