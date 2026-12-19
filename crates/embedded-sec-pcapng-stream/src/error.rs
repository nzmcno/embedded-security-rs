//! Crate error type.

use core::fmt;

/// Errors returned by the pcapng reader and writer.
///
/// No variant carries packet, option or secret bytes; only codes and lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input slice ended inside a block ([`crate::SliceReader`] only;
    /// the incremental parser reports [`crate::Parsed::NeedMore`] instead).
    Truncated,
    /// The first block of the stream is not a Section Header Block.
    MissingSectionHeader,
    /// The Section Header Block byte-order magic is neither `0x1A2B3C4D`
    /// in little- nor in big-endian order.
    BadByteOrderMagic,
    /// The Section Header Block declares a version this crate does not read
    /// (supported: major 1, minor 0 or 2).
    UnsupportedVersion {
        /// Declared major version.
        major: u16,
        /// Declared minor version.
        minor: u16,
    },
    /// The Section Length is negative (other than -1) or not a multiple of 4.
    InvalidSectionLength,
    /// Block Total Length is below 12 octets or below the fixed body size of
    /// the block type.
    BlockTooShort {
        /// Block type code.
        block_type: u32,
        /// Declared Block Total Length.
        total_len: u32,
    },
    /// Block Total Length is not a multiple of 4.
    UnalignedBlockLength(u32),
    /// Block Total Length exceeds [`crate::Limits::max_block_len`] (or the
    /// platform's address space).
    BlockTooLarge(u32),
    /// The trailing Block Total Length differs from the leading one.
    TrailingLengthMismatch {
        /// Leading Block Total Length.
        leading: u32,
        /// Trailing Block Total Length.
        trailing: u32,
    },
    /// A packet or secrets length (plus 32-bit padding) does not fit in the
    /// block body.
    PayloadExceedsBlock {
        /// Block type code.
        block_type: u32,
        /// Declared payload length in octets.
        len: u32,
    },
    /// An option header or padded option value runs past the end of the block.
    TruncatedOption,
    /// An option has a length that is invalid for its code.
    InvalidOptionLength {
        /// Option code.
        code: u16,
        /// Declared option length.
        len: u16,
    },
    /// Bytes follow the `opt_endofopt` option inside the block.
    DataAfterEndOfOptions,
    /// More options than [`crate::Limits::max_options`].
    TooManyOptions,
    /// A Name Resolution record header or padded value runs past the block.
    TruncatedRecord,
    /// A Name Resolution record of a known type is too short or its names
    /// are not zero-terminated, or `nrb_record_end` has a non-zero length.
    InvalidRecord {
        /// Record type code.
        record_type: u16,
    },
    /// The Name Resolution Block has no `nrb_record_end` record.
    MissingRecordEnd,
    /// More Name Resolution records than [`crate::Limits::max_name_records`].
    TooManyRecords,
    /// More Interface Description Blocks in one section than the parser's
    /// `MAX_IF` capacity.
    InterfaceTableFull,
    /// A block references an interface ID with no preceding Interface
    /// Description Block in the current section.
    UnknownInterface(u32),
    /// A timestamp conversion overflowed `u64` nanoseconds or is before
    /// 1970-01-01.
    TimestampOverflow,
    /// Writer: the output buffer is too small; `needed` octets are required.
    BufferTooSmall {
        /// Octets required for the block.
        needed: usize,
    },
    /// Writer: a length does not fit the 32-bit pcapng length fields.
    LengthOverflow,
    /// Writer: an argument violates the format (e.g. original length smaller
    /// than captured length, timestamp exponent above 127).
    InvalidArgument,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated inside a block"),
            Self::MissingSectionHeader => f.write_str("stream does not start with a section header block"),
            Self::BadByteOrderMagic => f.write_str("invalid section header byte-order magic"),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported pcapng version {major}.{minor}")
            }
            Self::InvalidSectionLength => f.write_str("invalid section length"),
            Self::BlockTooShort { block_type, total_len } => {
                write!(f, "block type {block_type:#010x} too short ({total_len} octets)")
            }
            Self::UnalignedBlockLength(len) => {
                write!(f, "block total length {len} is not a multiple of 4")
            }
            Self::BlockTooLarge(len) => write!(f, "block total length {len} exceeds limit"),
            Self::TrailingLengthMismatch { leading, trailing } => {
                write!(f, "trailing block length {trailing} differs from leading {leading}")
            }
            Self::PayloadExceedsBlock { block_type, len } => {
                write!(f, "payload length {len} exceeds block type {block_type:#010x}")
            }
            Self::TruncatedOption => f.write_str("option truncated"),
            Self::InvalidOptionLength { code, len } => {
                write!(f, "invalid length {len} for option code {code}")
            }
            Self::DataAfterEndOfOptions => f.write_str("data after end-of-options"),
            Self::TooManyOptions => f.write_str("too many options"),
            Self::TruncatedRecord => f.write_str("name resolution record truncated"),
            Self::InvalidRecord { record_type } => {
                write!(f, "invalid name resolution record type {record_type}")
            }
            Self::MissingRecordEnd => f.write_str("name resolution block lacks record end"),
            Self::TooManyRecords => f.write_str("too many name resolution records"),
            Self::InterfaceTableFull => f.write_str("interface table full"),
            Self::UnknownInterface(id) => write!(f, "unknown interface id {id}"),
            Self::TimestampOverflow => f.write_str("timestamp out of range"),
            Self::BufferTooSmall { needed } => {
                write!(f, "output buffer too small ({needed} octets needed)")
            }
            Self::LengthOverflow => f.write_str("length exceeds 32-bit field"),
            Self::InvalidArgument => f.write_str("invalid argument"),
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
            Error::MissingSectionHeader,
            Error::BadByteOrderMagic,
            Error::UnsupportedVersion { major: 2, minor: 0 },
            Error::InvalidSectionLength,
            Error::BlockTooShort { block_type: 1, total_len: 8 },
            Error::UnalignedBlockLength(13),
            Error::BlockTooLarge(u32::MAX),
            Error::TrailingLengthMismatch { leading: 12, trailing: 16 },
            Error::PayloadExceedsBlock { block_type: 6, len: 9 },
            Error::TruncatedOption,
            Error::InvalidOptionLength { code: 9, len: 2 },
            Error::DataAfterEndOfOptions,
            Error::TooManyOptions,
            Error::TruncatedRecord,
            Error::InvalidRecord { record_type: 1 },
            Error::MissingRecordEnd,
            Error::TooManyRecords,
            Error::InterfaceTableFull,
            Error::UnknownInterface(3),
            Error::TimestampOverflow,
            Error::BufferTooSmall { needed: 28 },
            Error::LengthOverflow,
            Error::InvalidArgument,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with('.'));
            let first = s.chars().next().unwrap_or('a');
            assert!(!first.is_uppercase(), "{s}");
        }
    }
}
