use core::fmt;

/// Construction / configuration errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A buffer capacity of zero was requested.
    ZeroCapacity,
    /// A redaction pattern is empty.
    EmptyPattern,
    /// More than [`crate::Redaction::MAX_PATTERNS`] redaction patterns.
    TooManyPatterns,
    /// A redaction pattern is longer than [`crate::Redaction::MAX_PATTERN_LEN`].
    PatternTooLong,
    /// A zero idle-gap threshold or rate window.
    InvalidWindow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCapacity => f.write_str("buffer capacity must be non-zero"),
            Self::EmptyPattern => f.write_str("redaction pattern is empty"),
            Self::TooManyPatterns => f.write_str("too many redaction patterns"),
            Self::PatternTooLong => f.write_str("redaction pattern too long"),
            Self::InvalidWindow => f.write_str("idle gap and window must be non-zero"),
        }
    }
}

impl core::error::Error for Error {}

/// A framing problem reported in-band by a frame decoder. The decoder has already
/// resynchronised when it reports one; decoding continues with the next byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FrameError {
    /// The frame exceeded the decoder capacity and was dropped.
    Overflow {
        /// Bytes that did not fit (saturating).
        discarded: u32,
    },
    /// SLIP: an ESC byte was followed by END; the frame was aborted.
    AbortedEscape,
    /// COBS: the delimiter appeared inside a code block; the frame was dropped.
    CobsInvalid,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow { discarded } => {
                write!(f, "frame overflow, {discarded} bytes discarded")
            }
            Self::AbortedEscape => f.write_str("escape followed by frame end"),
            Self::CobsInvalid => f.write_str("invalid cobs frame"),
        }
    }
}

impl core::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display() {
        assert_eq!(
            FrameError::Overflow { discarded: 3 }.to_string(),
            "frame overflow, 3 bytes discarded"
        );
        assert_eq!(Error::ZeroCapacity.to_string(), "buffer capacity must be non-zero");
        for e in [
            Error::EmptyPattern,
            Error::TooManyPatterns,
            Error::PatternTooLong,
            Error::InvalidWindow,
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert!(!FrameError::AbortedEscape.to_string().is_empty());
        assert!(!FrameError::CobsInvalid.to_string().is_empty());
    }
}
