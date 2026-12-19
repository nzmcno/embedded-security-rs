use core::fmt;

/// Structural errors that stop table parsing.
///
/// These mirror the conditions under which the ESP-IDF bootloader rejects a table.
/// Configuration problems are reported as [`crate::Finding`]s by [`crate::inspect()`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A slot is neither an entry (`0x50AA`), an MD5 record (`0xEBEB`) nor the end marker.
    InvalidMagic {
        /// Zero-based 32-byte slot index.
        slot: u8,
        /// Magic found (little-endian u16).
        magic: u16,
    },
    /// A second MD5 record was found.
    DuplicateMd5 {
        /// Slot of the second MD5 record.
        slot: u8,
    },
    /// All 96 slots of the 0xC00-byte table were used without an end marker.
    MissingTerminator,
    /// The input ended before an end marker (fewer than 0xC00 bytes supplied).
    Truncated,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { slot, magic } => {
                write!(f, "slot {slot}: invalid magic 0x{magic:04x}")
            }
            Self::DuplicateMd5 { slot } => write!(f, "slot {slot}: second md5 record"),
            Self::MissingTerminator => f.write_str("partition table has no end marker"),
            Self::Truncated => f.write_str("input ended before the partition table end marker"),
        }
    }
}

impl core::error::Error for Error {}
