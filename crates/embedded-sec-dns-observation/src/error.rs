//! Error type for the wire-format reader.

use core::fmt;

/// Errors returned while reading a DNS message.
///
/// Every variant describes *why* the input is not a well-formed RFC 1035
/// message (or why a caller buffer was too small). Analysis code turns these
/// into findings instead of failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The message is longer than [`Limits::max_message_len`](crate::Limits).
    TooLong,
    /// Input ended in the middle of a header, question, record or name.
    Truncated,
    /// A section count announces more entries than the message contains: the
    /// data ended exactly at an entry boundary.
    CountExceedsData,
    /// A section count is larger than
    /// [`Limits::max_records_per_section`](crate::Limits).
    TooManyRecords,
    /// A label length octet is larger than 63 (RFC 1035 §2.3.4). Octets
    /// `0x40..=0xBF` (deprecated extended or reserved label types, RFC 6891
    /// §5) are reported with this variant as well.
    LabelTooLong,
    /// A decoded name exceeds 255 octets in wire form (RFC 1035 §2.3.4).
    NameTooLong,
    /// A compression pointer targets an offset after itself.
    ForwardPointer,
    /// A compression pointer targets itself or the label run that contains
    /// it, which would make decoding loop forever.
    PointerLoop,
    /// A name used more compression pointers than
    /// [`Limits::max_pointer_jumps`](crate::Limits).
    TooManyPointerJumps,
    /// The rdata length is inconsistent with the record type, or rdata
    /// contents do not exactly fill it.
    InvalidRdLength,
    /// A caller-provided output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::TooLong => "message exceeds configured maximum length",
            Self::Truncated => "message truncated",
            Self::CountExceedsData => "section count exceeds the entries present",
            Self::TooManyRecords => "section count exceeds configured maximum",
            Self::LabelTooLong => "label longer than 63 octets",
            Self::NameTooLong => "name longer than 255 octets",
            Self::ForwardPointer => "compression pointer does not point backwards",
            Self::PointerLoop => "compression pointer loop",
            Self::TooManyPointerJumps => "too many compression pointer jumps",
            Self::InvalidRdLength => "rdata length invalid for record type",
            Self::BufferTooSmall => "output buffer too small",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_nonempty() {
        let all = [
            Error::TooLong,
            Error::Truncated,
            Error::CountExceedsData,
            Error::TooManyRecords,
            Error::LabelTooLong,
            Error::NameTooLong,
            Error::ForwardPointer,
            Error::PointerLoop,
            Error::TooManyPointerJumps,
            Error::InvalidRdLength,
            Error::BufferTooSmall,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(s.chars().next().is_some_and(|c| c.is_ascii_lowercase()));
        }
    }
}
