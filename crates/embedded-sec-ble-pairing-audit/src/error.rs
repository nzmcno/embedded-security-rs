//! Parse errors.

use core::fmt;

/// Errors returned by [`parse_pdu`](crate::parse_pdu).
///
/// Errors never carry PDU bytes, only the command code and lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input slice is empty (no Code octet).
    Empty,
    /// The PDU is shorter than the fixed length its command code requires.
    Truncated {
        /// Command code octet.
        code: u8,
        /// Required total length in octets, including the code octet.
        expected: usize,
        /// Supplied length in octets.
        actual: usize,
    },
    /// The PDU is longer than the fixed length its command code requires
    /// (Core Vol 3 Part H §3.5.5 reason 0x0A treats an invalid command length
    /// as invalid parameters).
    TrailingData {
        /// Command code octet.
        code: u8,
        /// Required total length in octets, including the code octet.
        expected: usize,
        /// Supplied length in octets.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty SMP PDU"),
            Self::Truncated {
                code,
                expected,
                actual,
            } => write!(
                f,
                "SMP command 0x{code:02X} truncated: {actual} of {expected} octets"
            ),
            Self::TrailingData {
                code,
                expected,
                actual,
            } => write!(
                f,
                "SMP command 0x{code:02X} has invalid length {actual} (expected {expected})"
            ),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_stable_and_payload_free() {
        assert_eq!(Error::Empty.to_string(), "empty SMP PDU");
        assert_eq!(
            Error::Truncated {
                code: 0x01,
                expected: 7,
                actual: 3
            }
            .to_string(),
            "SMP command 0x01 truncated: 3 of 7 octets"
        );
        assert_eq!(
            Error::TrailingData {
                code: 0x05,
                expected: 2,
                actual: 4
            }
            .to_string(),
            "SMP command 0x05 has invalid length 4 (expected 2)"
        );
    }
}
