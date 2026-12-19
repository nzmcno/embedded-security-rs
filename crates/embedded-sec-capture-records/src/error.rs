use core::fmt;

/// Format and validation errors returned by this crate.
///
/// Errors never carry packet bytes, so they are safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete header or record was read.
    Truncated,
    /// The first four bytes are not a classic pcap magic number in either byte order.
    BadMagic,
    /// The file header declares a version other than 2.4.
    UnsupportedVersion {
        /// Major version found in the header.
        major: u16,
        /// Minor version found in the header.
        minor: u16,
    },
    /// SnapLen is zero, which the format forbids.
    ZeroSnaplen,
    /// Reserved bits of the LinkType/additional-information field are set.
    ReservedLinkTypeBits,
    /// FCS length (in 16-bit words) is larger than 15.
    InvalidFcsLength,
    /// A record's captured length exceeds the file's SnapLen.
    CapturedExceedsSnaplen,
    /// A record's captured length exceeds the reader's configured limit.
    CapturedExceedsLimit,
    /// The sub-second timestamp field is out of range for the resolution.
    InvalidSubsecond,
    /// The reader's maximum record count was reached before the end of input.
    TooManyRecords,
    /// A length or timestamp does not fit the on-disk field width.
    LengthOverflow,
    /// An original length smaller than the captured length was supplied.
    OriginalBelowCaptured,
    /// A metadata record has an unknown format version.
    UnsupportedMetaVersion,
    /// A metadata record has unknown flag bits, a reserved direction or
    /// non-zero reserved bytes.
    InvalidMetaFlags,
    /// The output buffer is smaller than the encoded structure.
    BufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::BadMagic => f.write_str("not a classic pcap magic number"),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported pcap version {major}.{minor}")
            }
            Self::ZeroSnaplen => f.write_str("snaplen is zero"),
            Self::ReservedLinkTypeBits => f.write_str("reserved link type bits set"),
            Self::InvalidFcsLength => f.write_str("fcs length out of range"),
            Self::CapturedExceedsSnaplen => f.write_str("captured length exceeds snaplen"),
            Self::CapturedExceedsLimit => f.write_str("captured length exceeds configured limit"),
            Self::InvalidSubsecond => f.write_str("sub-second timestamp out of range"),
            Self::TooManyRecords => f.write_str("record limit reached"),
            Self::LengthOverflow => f.write_str("value does not fit field width"),
            Self::OriginalBelowCaptured => f.write_str("original length below captured length"),
            Self::UnsupportedMetaVersion => f.write_str("unsupported metadata record version"),
            Self::InvalidMetaFlags => f.write_str("invalid metadata record flags"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}

/// Error returned by [`PcapWriter`](crate::PcapWriter) operations.
///
/// `E` is the error type of the underlying [`ByteSink`](crate::ByteSink).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WriteError<E> {
    /// The sink reported an error. The sink may hold a partially written
    /// record unless it reports capacity (see [`ByteSink::remaining_capacity`](crate::ByteSink::remaining_capacity)).
    Sink(E),
    /// The sink reported too little remaining capacity; nothing was written.
    InsufficientCapacity {
        /// Bytes required for the complete header or record.
        needed: usize,
        /// Bytes the sink reported as available.
        available: usize,
    },
    /// The supplied values cannot be encoded; nothing was written.
    Format(Error),
}

impl<E> From<Error> for WriteError<E> {
    fn from(e: Error) -> Self {
        Self::Format(e)
    }
}

impl<E: fmt::Display> fmt::Display for WriteError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sink(e) => write!(f, "sink error: {e}"),
            Self::InsufficientCapacity { needed, available } => {
                write!(f, "insufficient sink capacity: need {needed}, have {available}")
            }
            Self::Format(e) => write!(f, "format error: {e}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for WriteError<E> {}
