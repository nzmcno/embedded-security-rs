use core::fmt;

/// Errors returned when a signature block or sector cannot be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Fewer bytes were supplied than the structure needs.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes supplied.
        available: usize,
    },
    /// Byte 0 is not the Secure Boot v2 magic `0xE7`.
    BadMagic(u8),
    /// Byte 1 is not `0x02` (RSA Secure Boot v2). `0x03` is believed to
    /// denote an ECDSA Secure Boot v2 block (unverified against ESP-IDF
    /// `esp_secure_boot.h`), whose layout this crate does not parse.
    UnsupportedVersion(u8),
    /// The stored CRC32 (bytes 1196..1200, little-endian) does not match the
    /// CRC-32/ISO-HDLC of bytes 0..1196.
    CrcMismatch {
        /// CRC stored in the block.
        stored: u32,
        /// CRC computed over the block.
        computed: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: need {needed} bytes, got {available}")
            }
            Self::BadMagic(b) => write!(f, "bad signature block magic 0x{b:02x}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported signature block version 0x{v:02x}")
            }
            Self::CrcMismatch { stored, computed } => write!(
                f,
                "signature block crc mismatch: stored 0x{stored:08x}, computed 0x{computed:08x}"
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
    fn display() {
        assert_eq!(
            Error::Truncated { needed: 1216, available: 3 }.to_string(),
            "input truncated: need 1216 bytes, got 3"
        );
        assert_eq!(Error::BadMagic(0xff).to_string(), "bad signature block magic 0xff");
        assert_eq!(
            Error::UnsupportedVersion(3).to_string(),
            "unsupported signature block version 0x03"
        );
        assert_eq!(
            Error::CrcMismatch { stored: 1, computed: 0xabcd }.to_string(),
            "signature block crc mismatch: stored 0x00000001, computed 0x0000abcd"
        );
    }
}
