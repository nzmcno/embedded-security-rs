//! Typed parse errors.

use core::fmt;

/// Errors returned while reading an mDNS message.
///
/// Policy problems (oversized records, names outside `.local`, ...) are not
/// errors; they are reported as [`crate::Finding`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete structure was read.
    Truncated,
    /// A label length octet used a reserved prefix (`0b01` or `0b10`,
    /// RFC 1035 §4.1.4, RFC 6891 §5). Carries the offending octet.
    InvalidLabelType(u8),
    /// A compression pointer did not point strictly before the start of the
    /// label run containing it (forward, self or looping pointer). This rule
    /// makes the run start strictly decrease, so loops are impossible.
    ForwardPointer,
    /// More than [`crate::MAX_POINTER_JUMPS`] compression pointers were
    /// followed while reading one name.
    TooManyPointers,
    /// The uncompressed name exceeded 255 octets (RFC 1035 §3.1).
    NameTooLong,
    /// RDATA length is impossible for the record type (A must be 4 octets,
    /// AAAA 16, SRV at least 7).
    BadRdataLength {
        /// Raw record type.
        rtype: u16,
        /// RDLENGTH from the record.
        len: u16,
    },
    /// A name embedded in RDATA (PTR or SRV target) did not end exactly at
    /// the end of RDATA.
    RdataNameOverrun,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::InvalidLabelType(b) => write!(f, "reserved label type in length octet 0x{b:02x}"),
            Self::ForwardPointer => f.write_str("compression pointer does not point backwards"),
            Self::TooManyPointers => f.write_str("too many compression pointers in one name"),
            Self::NameTooLong => f.write_str("name longer than 255 octets"),
            Self::BadRdataLength { rtype, len } => {
                write!(f, "rdata length {len} invalid for record type {rtype}")
            }
            Self::RdataNameOverrun => f.write_str("name in rdata does not end at rdata end"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_nonempty() {
        let all = [
            Error::Truncated,
            Error::InvalidLabelType(0x40),
            Error::ForwardPointer,
            Error::TooManyPointers,
            Error::NameTooLong,
            Error::BadRdataLength { rtype: 1, len: 3 },
            Error::RdataNameOverrun,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(s.chars().next().is_some_and(|c| !c.is_uppercase()));
        }
    }
}
