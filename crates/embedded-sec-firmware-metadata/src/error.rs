use core::fmt;

/// Structural errors that stop image parsing.
///
/// Semantic problems (wrong chip, checksum mismatch, overlapping segments, ...) are not
/// errors; they are reported as [`crate::Finding`]s by [`crate::assess()`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input is shorter than the 24-byte image header.
    TruncatedHeader,
    /// The first byte is not the image magic `0xE9`.
    InvalidMagic(u8),
    /// The header declares more than [`crate::MAX_SEGMENTS`] segments.
    TooManySegments(u8),
    /// A segment header (8 bytes) does not fit in the input.
    TruncatedSegmentHeader {
        /// Zero-based segment index.
        index: u8,
    },
    /// Segment data extends past the end of the input.
    TruncatedSegmentData {
        /// Zero-based segment index.
        index: u8,
    },
    /// The 16-byte aligned block holding the checksum byte does not fit in the input.
    TruncatedChecksum,
    /// `hash_appended` is set but fewer than 32 bytes follow the checksum block.
    TruncatedAppendedHash,
    /// An offset or length computation overflowed the platform's `usize`/`u32`.
    LengthOverflow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => f.write_str("input shorter than the 24-byte image header"),
            Self::InvalidMagic(m) => write!(f, "invalid image magic 0x{m:02x} (expected 0xe9)"),
            Self::TooManySegments(n) => write!(f, "segment count {n} exceeds maximum of 16"),
            Self::TruncatedSegmentHeader { index } => {
                write!(f, "segment {index} header truncated")
            }
            Self::TruncatedSegmentData { index } => write!(f, "segment {index} data truncated"),
            Self::TruncatedChecksum => f.write_str("checksum block truncated"),
            Self::TruncatedAppendedHash => f.write_str("appended sha-256 hash truncated"),
            Self::LengthOverflow => f.write_str("offset or length overflow"),
        }
    }
}

impl core::error::Error for Error {}
