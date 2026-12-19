//! Error type.

use core::fmt;

/// Errors from constructing frame metadata or configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Identifier outside 0..=0x7FF (standard) or 0..=0x1FFF_FFFF (extended).
    InvalidId {
        /// Rejected raw value.
        raw: u32,
    },
    /// DLC above 15 (saturated at 255 for larger adapter values).
    InvalidDlc(u8),
    /// Supplied payload length does not match the DLC.
    DataLengthMismatch {
        /// DLC field.
        dlc: u8,
        /// Supplied payload length (saturated at `u16::MAX`).
        len: u16,
    },
    /// A bitrate of 0 bit/s was configured.
    ZeroBitrate,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId { raw } => write!(f, "invalid CAN identifier {raw:#x}"),
            Self::InvalidDlc(dlc) => write!(f, "invalid DLC {dlc}"),
            Self::DataLengthMismatch { dlc, len } => {
                write!(f, "payload length {len} does not match DLC {dlc}")
            }
            Self::ZeroBitrate => f.write_str("bitrate must be non-zero"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_nonempty() {
        for e in [
            Error::InvalidId { raw: 0x800 },
            Error::InvalidDlc(16),
            Error::DataLengthMismatch { dlc: 2, len: 3 },
            Error::ZeroBitrate,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
