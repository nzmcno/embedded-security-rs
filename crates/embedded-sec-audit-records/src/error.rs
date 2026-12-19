use core::fmt;

/// Errors from building records or appending them to a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Text exceeds its fixed capacity.
    TextTooLong,
    /// An actor/subject identifier was empty.
    EmptyIdent,
    /// A field key is empty, too long or outside `[a-z][a-z0-9_.-]*`.
    InvalidKey,
    /// The record already holds [`crate::MAX_FIELDS`] fields.
    FieldsFull,
    /// A field with the same key already exists in the record.
    DuplicateKey,
    /// The log is full (reject policy) or has zero capacity.
    LogFull,
    /// The `u64` sequence space is exhausted; the log refuses further records.
    SequenceExhausted,
    /// Internal canonical encoding failed (should be unreachable).
    Encoding,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TextTooLong => "text exceeds fixed capacity",
            Self::EmptyIdent => "identifier is empty",
            Self::InvalidKey => "invalid field key",
            Self::FieldsFull => "record field capacity exhausted",
            Self::DuplicateKey => "duplicate field key",
            Self::LogFull => "record log is full",
            Self::SequenceExhausted => "sequence numbers exhausted",
            Self::Encoding => "canonical encoding failed",
        })
    }
}

impl core::error::Error for Error {}

/// Errors from binary encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncodeError {
    /// The output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// Errors from strict binary decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeError {
    /// Input ended before the frame or a field was complete.
    Truncated,
    /// `body_len` exceeds [`crate::binary::MAX_BODY_LEN`].
    BodyTooLong,
    /// Unknown format version.
    UnsupportedVersion(u8),
    /// Reserved flag bits are set.
    ReservedFlags(u8),
    /// Unknown outcome code.
    InvalidOutcome(u8),
    /// Unknown sensitivity code.
    InvalidSensitivity(u8),
    /// A length byte is outside its allowed range.
    InvalidLength,
    /// Text is not valid UTF-8.
    InvalidUtf8,
    /// A field key violates the key charset.
    InvalidKey,
    /// Two fields share a key.
    DuplicateKey,
    /// More than [`crate::MAX_FIELDS`] fields.
    TooManyFields(u8),
    /// Unknown field value tag.
    InvalidValueTag(u8),
    /// Boolean byte is neither 0 nor 1.
    InvalidBool(u8),
    /// Bytes remain inside the frame after the last element.
    TrailingBytes,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::BodyTooLong => f.write_str("frame body too long"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            Self::ReservedFlags(v) => write!(f, "reserved flag bits set: {v:#04x}"),
            Self::InvalidOutcome(v) => write!(f, "invalid outcome code {v}"),
            Self::InvalidSensitivity(v) => write!(f, "invalid sensitivity code {v}"),
            Self::InvalidLength => f.write_str("length out of range"),
            Self::InvalidUtf8 => f.write_str("text is not valid utf-8"),
            Self::InvalidKey => f.write_str("invalid field key"),
            Self::DuplicateKey => f.write_str("duplicate field key"),
            Self::TooManyFields(n) => write!(f, "too many fields: {n}"),
            Self::InvalidValueTag(t) => write!(f, "invalid field value tag {t}"),
            Self::InvalidBool(b) => write!(f, "invalid boolean byte {b}"),
            Self::TrailingBytes => f.write_str("trailing bytes inside frame"),
        }
    }
}

impl core::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages_are_lowercase() {
        assert_eq!(Error::LogFull.to_string(), "record log is full");
        assert_eq!(EncodeError::BufferTooSmall.to_string(), "output buffer too small");
        assert_eq!(
            DecodeError::ReservedFlags(0x08).to_string(),
            "reserved flag bits set: 0x08"
        );
        assert_eq!(
            DecodeError::UnsupportedVersion(2).to_string(),
            "unsupported format version 2"
        );
    }
}
