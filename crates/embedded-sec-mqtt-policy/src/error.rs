//! Decoding errors.

use core::fmt;

/// Errors returned when MQTT bytes cannot be decoded far enough to analyse.
///
/// Rule violations that still allow decoding (reserved flags, wildcards in a
/// topic name, ...) are not errors; they are reported as
/// [`FindingKind::ProtocolViolation`](crate::FindingKind::ProtocolViolation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input slice ended before the fixed header or the number of bytes
    /// announced by the Remaining Length field.
    Truncated,
    /// A Variable Byte Integer had the continuation bit set in its fourth byte
    /// (MQTT 3.1.1 §2.2.3, MQTT 5.0 §1.5.5).
    MalformedVariableByteInteger,
    /// A field inside the packet body extended past the Remaining Length.
    FieldOverrun,
    /// Bytes remained after the last field of a packet whose layout is fully
    /// defined (CONNECT, MQTT 5 CONNACK).
    TrailingBytes,
    /// A UTF-8 encoded string field was not well-formed UTF-8
    /// (MQTT 3.1.1 §1.5.3, MQTT 5.0 §1.5.4).
    InvalidUtf8,
    /// A UTF-8 encoded string field contained the null character U+0000.
    NullCharacter,
    /// The CONNECT protocol name was neither `MQTT` nor `MQIsdp`.
    UnknownProtocolName,
    /// The CONNECT protocol level is not 3, 4 or 5, so the packet layout is unknown.
    UnsupportedProtocolLevel(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::MalformedVariableByteInteger => {
                f.write_str("variable byte integer longer than four bytes")
            }
            Self::FieldOverrun => f.write_str("field extends past the remaining length"),
            Self::TrailingBytes => f.write_str("unexpected bytes after the last field"),
            Self::InvalidUtf8 => f.write_str("string field is not valid utf-8"),
            Self::NullCharacter => f.write_str("string field contains u+0000"),
            Self::UnknownProtocolName => f.write_str("unknown connect protocol name"),
            Self::UnsupportedProtocolLevel(level) => {
                write!(f, "unsupported protocol level {level}")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_has_no_trailing_period() {
        let all = [
            Error::Truncated,
            Error::MalformedVariableByteInteger,
            Error::FieldOverrun,
            Error::TrailingBytes,
            Error::InvalidUtf8,
            Error::NullCharacter,
            Error::UnknownProtocolName,
            Error::UnsupportedProtocolLevel(9),
        ];
        for e in all {
            let text = e.to_string();
            assert!(!text.is_empty());
            assert!(!text.ends_with('.'));
            assert_eq!(text, text.to_lowercase());
        }
        assert_eq!(Error::UnsupportedProtocolLevel(9).to_string(), "unsupported protocol level 9");
    }
}
