//! Structural parse errors.

use core::fmt;

/// Structural errors that stop a frame from being parsed.
///
/// Field-level problems inside a well-framed PDU (quantities, byte counts) are reported as
/// [`FieldIssue`](crate::FieldIssue) values inside findings instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete header or PDU was read.
    Truncated,
    /// Input is longer than the protocol maximum. `len` is saturated at `u16::MAX`.
    TooLong {
        /// Observed length in bytes (saturating).
        len: u16,
    },
    /// The PDU contains no function code byte.
    EmptyPdu,
    /// MBAP protocol identifier is not 0, so the frame is not Modbus.
    ProtocolId(u16),
    /// MBAP length field is outside `2..=254` (unit id plus a PDU of 1..=253 bytes).
    LengthOutOfRange(u16),
    /// RTU CRC-16 check failed.
    CrcMismatch {
        /// CRC computed over address and PDU.
        computed: u16,
        /// CRC carried in the frame (low byte first on the wire).
        received: u16,
    },
    /// Bytes remain after one complete ADU where exactly one ADU was expected.
    TrailingBytes {
        /// Number of extra bytes (saturating).
        extra: u16,
    },
    /// Function code 0 (never valid) or a code with the exception bit set in a request.
    InvalidFunctionCode(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::TooLong { len } => write!(f, "frame too long ({len} bytes)"),
            Self::EmptyPdu => f.write_str("empty PDU"),
            Self::ProtocolId(id) => write!(f, "MBAP protocol identifier {id:#06x} is not Modbus"),
            Self::LengthOutOfRange(len) => write!(f, "MBAP length {len} out of range 2..=254"),
            Self::CrcMismatch { computed, received } => write!(
                f,
                "RTU CRC mismatch (computed {computed:#06x}, received {received:#06x})"
            ),
            Self::TrailingBytes { extra } => write!(f, "{extra} trailing bytes after ADU"),
            Self::InvalidFunctionCode(code) => write!(f, "invalid function code {code:#04x}"),
        }
    }
}

impl core::error::Error for Error {}

/// Convert a length to `u16`, saturating at `u16::MAX`.
pub(crate) fn saturate_len(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_nonempty_without_trailing_period() {
        let all = [
            Error::Truncated,
            Error::TooLong { len: 300 },
            Error::EmptyPdu,
            Error::ProtocolId(1),
            Error::LengthOutOfRange(0),
            Error::CrcMismatch { computed: 1, received: 2 },
            Error::TrailingBytes { extra: 3 },
            Error::InvalidFunctionCode(0),
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with('.'), "{s}");
        }
    }

    #[test]
    fn saturate_len_bounds() {
        assert_eq!(saturate_len(0), 0);
        assert_eq!(saturate_len(65_535), u16::MAX);
        assert_eq!(saturate_len(65_536), u16::MAX);
    }
}
