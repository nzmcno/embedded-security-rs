//! Message format errors (RFC 7252 §3).

use core::fmt;

/// Errors that make a datagram unusable as a CoAP message ("message format
/// errors", RFC 7252 §3 and §4.2). Rule violations that still allow decoding
/// are reported as [`FindingKind::ProtocolViolation`](crate::FindingKind::ProtocolViolation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Fewer than 4 header bytes, or a token, extended option field or option
    /// value extends past the end of the datagram.
    Truncated,
    /// Version field is not 1 (§3: such messages are silently ignored).
    UnsupportedVersion(u8),
    /// Token Length 9..=15 (§3: reserved, message format error).
    InvalidTokenLength(u8),
    /// Option Delta nibble 15 in a byte that is not the payload marker (§3.1).
    ReservedOptionDelta,
    /// Option Length nibble 15 (§3.1).
    ReservedOptionLength,
    /// The accumulated option number exceeds 65 535.
    OptionNumberOverflow,
    /// A payload marker (0xFF) is followed by a zero-length payload (§3).
    EmptyPayloadAfterMarker,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("message truncated"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported coap version {v}"),
            Self::InvalidTokenLength(n) => write!(f, "reserved token length {n}"),
            Self::ReservedOptionDelta => f.write_str("reserved option delta 15"),
            Self::ReservedOptionLength => f.write_str("reserved option length 15"),
            Self::OptionNumberOverflow => f.write_str("option number exceeds 65535"),
            Self::EmptyPayloadAfterMarker => f.write_str("payload marker without payload"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_style() {
        let all = [
            Error::Truncated,
            Error::UnsupportedVersion(2),
            Error::InvalidTokenLength(9),
            Error::ReservedOptionDelta,
            Error::ReservedOptionLength,
            Error::OptionNumberOverflow,
            Error::EmptyPayloadAfterMarker,
        ];
        for e in all {
            let text = e.to_string();
            assert!(!text.is_empty());
            assert!(!text.ends_with('.'));
            assert_eq!(text, text.to_lowercase());
        }
        assert_eq!(Error::InvalidTokenLength(9).to_string(), "reserved token length 9");
    }
}
