//! Error type.

use core::fmt;

use crate::chip::Chip;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The chip's eFuse layout is not implemented (only ESP32-S3 is).
    UnsupportedChip(Chip),
    /// The byte input does not have the exact BLOCK0 length.
    InvalidLength {
        /// Required length in bytes ([`BLOCK0_BYTES`](crate::BLOCK0_BYTES)).
        expected: usize,
        /// Supplied length in bytes.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedChip(chip) => write!(
                f,
                "eFuse BLOCK0 layout for {chip} is not implemented (only ESP32-S3 is supported)"
            ),
            Self::InvalidLength { expected, actual } => write!(
                f,
                "eFuse BLOCK0 input must be exactly {expected} bytes, got {actual}"
            ),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::chip::Chip;
    use std::string::ToString;

    #[test]
    fn display_mentions_details() {
        let e = Error::UnsupportedChip(Chip::Esp32C6);
        assert!(e.to_string().contains("ESP32-C6"));
        let e = Error::InvalidLength {
            expected: 24,
            actual: 3,
        };
        let s = e.to_string();
        assert!(s.contains("24") && s.contains('3'));
    }

    #[test]
    fn is_core_error() {
        fn takes(_: &dyn core::error::Error) {}
        takes(&Error::UnsupportedChip(Chip::Esp32));
    }
}
