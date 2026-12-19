use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The total length would exceed `u64::MAX` (or a chunk length exceeds `u64`).
    LengthOverflow,
    /// The chunk counter would exceed `u64::MAX`.
    ChunkCountOverflow,
    /// The configured maximum total length would be exceeded.
    LengthLimitExceeded {
        /// Configured limit in bytes.
        limit: u64,
    },
    /// The configured maximum number of chunks would be exceeded.
    ChunkLimitExceeded {
        /// Configured limit.
        limit: u64,
    },
    /// The output buffer is too small.
    BufferTooSmall {
        /// Bytes required.
        needed: usize,
    },
    /// A hex string has the wrong length.
    InvalidHexLength {
        /// Expected number of hex digits.
        expected: usize,
        /// Number of bytes supplied.
        found: usize,
    },
    /// A byte of a hex string is not an ASCII hex digit.
    InvalidHexDigit {
        /// Zero-based byte position.
        position: usize,
    },
    /// A digest byte slice has the wrong length.
    InvalidDigestLength {
        /// Expected length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },
    /// An artifact id is empty.
    EmptyArtifactId,
    /// An artifact id is longer than [`crate::ARTIFACT_ID_MAX_LEN`] bytes.
    ArtifactIdTooLong {
        /// Supplied length.
        len: usize,
    },
    /// An artifact id byte is outside visible ASCII (`0x21..=0x7E`).
    InvalidArtifactIdByte {
        /// Zero-based byte position.
        position: usize,
    },
    /// The manifest is full.
    ManifestFull,
    /// The manifest already holds an entry with this id.
    DuplicateArtifact,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthOverflow => f.write_str("artifact length overflow"),
            Self::ChunkCountOverflow => f.write_str("chunk count overflow"),
            Self::LengthLimitExceeded { limit } => {
                write!(f, "artifact length limit of {limit} bytes exceeded")
            }
            Self::ChunkLimitExceeded { limit } => write!(f, "chunk limit of {limit} exceeded"),
            Self::BufferTooSmall { needed } => {
                write!(f, "output buffer too small, {needed} bytes needed")
            }
            Self::InvalidHexLength { expected, found } => {
                write!(f, "hex string has {found} characters, expected {expected}")
            }
            Self::InvalidHexDigit { position } => {
                write!(f, "invalid hex digit at position {position}")
            }
            Self::InvalidDigestLength { expected, found } => {
                write!(f, "digest has {found} bytes, expected {expected}")
            }
            Self::EmptyArtifactId => f.write_str("artifact id is empty"),
            Self::ArtifactIdTooLong { len } => write!(f, "artifact id of {len} bytes too long"),
            Self::InvalidArtifactIdByte { position } => {
                write!(f, "artifact id byte at position {position} is not visible ascii")
            }
            Self::ManifestFull => f.write_str("manifest is full"),
            Self::DuplicateArtifact => f.write_str("artifact id already in manifest"),
        }
    }
}

impl core::error::Error for Error {}
