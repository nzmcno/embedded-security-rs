use core::fmt;

use crate::{MAX_MANUAL_TEXT_LEN, MAX_QR_TEXT_LEN};

/// Reasons why a supplied text could not be decoded.
///
/// Variants carry positions and counts only. They never carry an input
/// character, a digit, a decoded byte or the check digit that was expected,
/// because each of those would reveal part of the passcode.
///
/// Positions are byte offsets into the text passed to the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The text is empty.
    Empty,
    /// The text is longer than [`MAX_QR_TEXT_LEN`] or [`MAX_MANUAL_TEXT_LEN`].
    TooLong,
    /// The QR text does not start with `MT:`.
    MissingPrefix,
    /// There is no Base-38 content after the prefix or between two `*`.
    EmptyPayload,
    /// The QR text holds several payloads; use
    /// [`parse_qr_payloads`](crate::parse_qr_payloads).
    Concatenated,
    /// A character is outside the Base-38 alphabet.
    InvalidBase38Char {
        /// Offset of the character.
        position: usize,
    },
    /// The Base-38 content ends in a group of 1 or 3 characters, which no byte
    /// sequence encodes to.
    InvalidBase38Length {
        /// Offset of the incomplete group.
        position: usize,
    },
    /// A Base-38 group encodes a number too large for its byte count.
    Base38ChunkOverflow {
        /// Offset of the group.
        position: usize,
    },
    /// Fewer than the 11 bytes of the fixed payload structure were decoded.
    QrPayloadTooShort {
        /// Number of bytes decoded.
        decoded: usize,
    },
    /// The QR payload version is not 0 (§5.1.3.1). The layout of other versions
    /// is unknown, so no field was decoded.
    UnsupportedQrVersion,
    /// The manual code contains something other than digits, `-` and spaces.
    InvalidManualChar {
        /// Offset of the character.
        position: usize,
    },
    /// The manual code does not have 11 or 21 digits.
    InvalidManualLength {
        /// Number of digits found.
        digits: usize,
    },
    /// The Verhoeff check digit of the manual code is wrong.
    CheckDigitMismatch,
    /// The first digit (8 or 9) announces a future manual code version.
    UnsupportedManualVersion,
    /// The first digit's Vendor/Product ID flag contradicts the number of digits.
    VidPidFlagMismatch,
    /// A digit group holds a number too large for its bit fields.
    ManualChunkOutOfRange,
    /// The Vendor ID or Product ID of a manual code exceeds 65535.
    ManualVendorProductOutOfRange,
}

impl Error {
    /// Returns the stable identifier of this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Empty => "MOB-E-EMPTY",
            Self::TooLong => "MOB-E-TOO-LONG",
            Self::MissingPrefix => "MOB-E-PREFIX",
            Self::EmptyPayload => "MOB-E-EMPTY-PAYLOAD",
            Self::Concatenated => "MOB-E-CONCATENATED",
            Self::InvalidBase38Char { .. } => "MOB-E-BASE38-CHAR",
            Self::InvalidBase38Length { .. } => "MOB-E-BASE38-LENGTH",
            Self::Base38ChunkOverflow { .. } => "MOB-E-BASE38-OVERFLOW",
            Self::QrPayloadTooShort { .. } => "MOB-E-QR-SHORT",
            Self::UnsupportedQrVersion => "MOB-E-QR-VERSION",
            Self::InvalidManualChar { .. } => "MOB-E-MANUAL-CHAR",
            Self::InvalidManualLength { .. } => "MOB-E-MANUAL-LENGTH",
            Self::CheckDigitMismatch => "MOB-E-CHECK-DIGIT",
            Self::UnsupportedManualVersion => "MOB-E-MANUAL-VERSION",
            Self::VidPidFlagMismatch => "MOB-E-MANUAL-FLAG",
            Self::ManualChunkOutOfRange => "MOB-E-MANUAL-RANGE",
            Self::ManualVendorProductOutOfRange => "MOB-E-MANUAL-VIDPID",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("text is empty"),
            Self::TooLong => write!(
                f,
                "text exceeds {MAX_QR_TEXT_LEN} bytes (QR) or {MAX_MANUAL_TEXT_LEN} bytes (manual code)"
            ),
            Self::MissingPrefix => f.write_str("QR text does not start with \"MT:\""),
            Self::EmptyPayload => f.write_str("no Base-38 content"),
            Self::Concatenated => f.write_str("QR text holds several payloads"),
            Self::InvalidBase38Char { position } => {
                write!(f, "character at offset {position} is not in the Base-38 alphabet")
            }
            Self::InvalidBase38Length { position } => {
                write!(f, "incomplete Base-38 group at offset {position}")
            }
            Self::Base38ChunkOverflow { position } => {
                write!(f, "Base-38 group at offset {position} is out of range")
            }
            Self::QrPayloadTooShort { decoded } => {
                write!(f, "QR payload has {decoded} bytes, at least 11 are required")
            }
            Self::UnsupportedQrVersion => f.write_str("QR payload version is not supported"),
            Self::InvalidManualChar { position } => {
                write!(f, "character at offset {position} is not a digit or separator")
            }
            Self::InvalidManualLength { digits } => {
                write!(f, "manual code has {digits} digits, 11 or 21 are required")
            }
            Self::CheckDigitMismatch => f.write_str("manual code check digit is wrong"),
            Self::UnsupportedManualVersion => f.write_str("manual code version is not supported"),
            Self::VidPidFlagMismatch => {
                f.write_str("manual code length contradicts its Vendor/Product ID flag")
            }
            Self::ManualChunkOutOfRange => f.write_str("manual code digit group is out of range"),
            Self::ManualVendorProductOutOfRange => {
                f.write_str("manual code Vendor or Product ID exceeds 65535")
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
    fn display_names_the_position() {
        let text = Error::InvalidBase38Char { position: 7 }.to_string();
        assert!(text.contains("offset 7"));
    }

    #[test]
    fn code_ignores_the_position() {
        assert_eq!(
            Error::Base38ChunkOverflow { position: 3 }.code(),
            Error::Base38ChunkOverflow { position: 8 }.code()
        );
    }
}
