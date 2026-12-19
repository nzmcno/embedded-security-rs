//! Error types.

use core::fmt;

/// Which chunking rule a record sequence violated.
///
/// Paraphrased from the NFC Forum NDEF Technical Specification: the first
/// chunk carries the type (and optional ID); every following chunk uses TNF
/// "Unchanged" (0x06), has a zero type length and no ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChunkViolation {
    /// A middle or terminating chunk does not use TNF 0x06 (Unchanged).
    TnfNotUnchanged,
    /// A middle or terminating chunk has a non-zero type length.
    TypeLengthNotZero,
    /// A middle or terminating chunk has the IL flag (ID present) set.
    IdPresent,
}

impl fmt::Display for ChunkViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TnfNotUnchanged => "continuation chunk does not use TNF unchanged",
            Self::TypeLengthNotZero => "continuation chunk has a non-zero type length",
            Self::IdPresent => "continuation chunk carries an ID",
        })
    }
}

/// Errors returned by this crate.
///
/// Offsets are byte offsets into the slice passed to the failing function.
/// Record indices are zero-based positions within the message being parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input is empty.
    Empty,
    /// Input ended before a complete structure starting at `offset` was read.
    Truncated {
        /// Offset of the structure that could not be completed.
        offset: usize,
    },
    /// A record payload length exceeds the caller's `Limits::max_payload_len`.
    PayloadTooLarge {
        /// Offset of the record header byte.
        offset: usize,
    },
    /// A length value does not fit the platform's `usize` or overflowed
    /// offset arithmetic.
    LengthOverflow {
        /// Offset of the record or TLV whose length overflowed.
        offset: usize,
    },
    /// More records than `Limits::max_records`.
    TooManyRecords {
        /// The configured limit.
        limit: u16,
    },
    /// The first record does not have the MB (message begin) flag.
    MissingMessageBegin,
    /// A record other than the first has the MB flag.
    UnexpectedMessageBegin {
        /// Record index.
        record: u16,
    },
    /// The input ended without a record carrying the ME (message end) flag.
    MissingMessageEnd,
    /// Bytes follow the record that carries the ME flag.
    TrailingBytes {
        /// Offset of the first trailing byte.
        offset: usize,
    },
    /// A record uses the reserved TNF value 0x07.
    ReservedTnf {
        /// Record index.
        record: u16,
    },
    /// A TNF Empty (0x00) record has a non-zero type, ID or payload length.
    InvalidEmptyRecord {
        /// Record index.
        record: u16,
    },
    /// A TNF Unknown (0x05) record has a non-zero type length.
    TypeLengthNotZero {
        /// Record index.
        record: u16,
    },
    /// TNF Unchanged (0x06) is used outside a chunk continuation.
    UnchangedOutsideChunk {
        /// Record index.
        record: u16,
    },
    /// A chunk continuation violates a chunking rule.
    InvalidChunk {
        /// Record index.
        record: u16,
        /// The rule violated.
        violation: ChunkViolation,
    },
    /// The message ends (ME) while a chunked payload is still open.
    UnterminatedChunk {
        /// Index of the record carrying ME.
        record: u16,
    },
    /// A TLV length field uses the reserved value or does not fit.
    InvalidTlvLength {
        /// Offset of the TLV tag byte.
        offset: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("input is empty"),
            Self::Truncated { offset } => write!(f, "input truncated at offset {offset}"),
            Self::PayloadTooLarge { offset } => {
                write!(f, "record at offset {offset}: payload exceeds the configured limit")
            }
            Self::LengthOverflow { offset } => write!(f, "length overflow at offset {offset}"),
            Self::TooManyRecords { limit } => write!(f, "more than {limit} records"),
            Self::MissingMessageBegin => f.write_str("first record lacks the MB flag"),
            Self::UnexpectedMessageBegin { record } => {
                write!(f, "record {record} has the MB flag but is not first")
            }
            Self::MissingMessageEnd => f.write_str("no record carries the ME flag"),
            Self::TrailingBytes { offset } => {
                write!(f, "trailing bytes after message end at offset {offset}")
            }
            Self::ReservedTnf { record } => write!(f, "record {record} uses reserved TNF 0x07"),
            Self::InvalidEmptyRecord { record } => {
                write!(f, "empty record {record} has non-zero lengths")
            }
            Self::TypeLengthNotZero { record } => {
                write!(f, "record {record} must have a zero type length")
            }
            Self::UnchangedOutsideChunk { record } => {
                write!(f, "record {record} uses TNF unchanged outside a chunk")
            }
            Self::InvalidChunk { record, violation } => {
                write!(f, "record {record}: {violation}")
            }
            Self::UnterminatedChunk { record } => {
                write!(f, "message ends at record {record} inside a chunked payload")
            }
            Self::InvalidTlvLength { offset } => write!(f, "invalid TLV length at offset {offset}"),
        }
    }
}

impl core::error::Error for Error {}
