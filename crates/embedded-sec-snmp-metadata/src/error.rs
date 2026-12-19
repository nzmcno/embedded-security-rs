use core::fmt;

/// Errors returned while decoding BER or SNMP structures.
///
/// Every variant is a small `Copy` value without payload bytes, so errors can be
/// logged or exported without leaking message content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete element was read.
    Truncated,
    /// The indefinite length form (`0x80`) was used; SNMP requires definite
    /// lengths (RFC 3417 §8).
    IndefiniteLength,
    /// A long-form length used more than four length octets, or the value does
    /// not fit `usize`.
    LengthTooLong,
    /// The high tag number form (low five tag bits all ones) is not used by SNMP.
    HighTagNumber,
    /// A different tag was found where a specific one is required.
    UnexpectedTag {
        /// Tag octet required by the structure.
        expected: u8,
        /// Tag octet actually found.
        found: u8,
    },
    /// Bytes remained after a complete structure.
    TrailingData,
    /// Constructed nesting exceeded [`crate::ber::MAX_DEPTH`].
    DepthExceeded,
    /// An INTEGER had zero content octets.
    InvalidInteger,
    /// An INTEGER was not minimally encoded (ITU-T X.690 §8.3.2).
    NonMinimalInteger,
    /// An INTEGER does not fit the 64-bit target type.
    IntegerOverflow,
    /// A decoded value lies outside the range allowed for its field.
    ValueOutOfRange,
    /// A NULL (or exception value) had non-empty content.
    InvalidNull,
    /// An OBJECT IDENTIFIER was empty, truncated or had a non-minimal
    /// sub-identifier (leading `0x80`, X.690 §8.19.2).
    InvalidOid,
    /// An OBJECT IDENTIFIER sub-identifier does not fit `u32`.
    OidArcOverflow,
    /// An OBJECT IDENTIFIER has more arcs than [`crate::Limits::max_oid_arcs`].
    TooManyOidArcs,
    /// More variable bindings than [`crate::Limits::max_varbinds`].
    TooManyVarBinds,
    /// The message is longer than [`crate::Limits::max_message_len`].
    MessageTooLarge,
    /// An IpAddress value did not have exactly four octets.
    InvalidIpAddress,
    /// SNMPv3 `msgFlags` was not exactly one octet.
    InvalidMsgFlags,
    /// A caller-provided output buffer was too small.
    BufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::IndefiniteLength => f.write_str("indefinite length form not allowed"),
            Self::LengthTooLong => f.write_str("length field too long"),
            Self::HighTagNumber => f.write_str("high tag number form not supported"),
            Self::UnexpectedTag { expected, found } => write!(
                f,
                "unexpected tag 0x{found:02x} (expected 0x{expected:02x})"
            ),
            Self::TrailingData => f.write_str("trailing data after structure"),
            Self::DepthExceeded => f.write_str("nesting depth exceeded"),
            Self::InvalidInteger => f.write_str("empty integer"),
            Self::NonMinimalInteger => f.write_str("integer not minimally encoded"),
            Self::IntegerOverflow => f.write_str("integer too large"),
            Self::ValueOutOfRange => f.write_str("value out of range for field"),
            Self::InvalidNull => f.write_str("null value with content"),
            Self::InvalidOid => f.write_str("invalid object identifier encoding"),
            Self::OidArcOverflow => f.write_str("object identifier arc overflow"),
            Self::TooManyOidArcs => f.write_str("too many object identifier arcs"),
            Self::TooManyVarBinds => f.write_str("too many variable bindings"),
            Self::MessageTooLarge => f.write_str("message exceeds size limit"),
            Self::InvalidIpAddress => f.write_str("ip address must be four octets"),
            Self::InvalidMsgFlags => f.write_str("msgFlags must be one octet"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}
