use core::fmt;

use crate::layout::Scheme;

/// Reasons a signature block, sector or image is not accepted.
///
/// Variants are ordered roughly by the order in which checks run: structural
/// checks first, then policy, then cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Fewer bytes were supplied than the structure needs (signature sector).
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes supplied.
        available: usize,
    },
    /// Byte 0 is not the Secure Boot v2 magic `0xE7`.
    BadMagic(u8),
    /// The stored CRC32 (bytes 1196..1200, little-endian) does not match the
    /// CRC-32/ISO-HDLC of bytes 0..1196.
    CrcMismatch {
        /// CRC stored in the block.
        stored: u32,
        /// CRC computed over the block.
        computed: u32,
    },
    /// Version byte is neither `0x02` (RSA) nor `0x03` (ECDSA).
    UnsupportedVersion(u8),
    /// ECDSA block whose curve id is not `2` (P-256). `1` is P-192.
    UnsupportedCurve(u8),
    /// The block uses a scheme whose Cargo feature (`rsa` / `ecdsa`) is disabled.
    SchemeNotEnabled(Scheme),
    /// The hashed image length is not a multiple of 4096 bytes, so it cannot be
    /// the content ESP-IDF hashes (see `VerifyOptions::require_sector_aligned_image`).
    ImageNotSectorAligned {
        /// Number of bytes hashed.
        len: u64,
    },
    /// The image digest stored in the block differs from the computed one.
    ImageDigestMismatch,
    /// The block's public-key digest does not match the expected (eFuse) digest.
    KeyDigestMismatch,
    /// An eFuse key digest must be 32 bytes (or 16 bytes on ESP32-C2).
    InvalidEfuseDigestLength(usize),
    /// No slot of the sector holds a structurally valid block whose key digest
    /// is in the trusted list.
    NoTrustedBlock,
    /// The RSA modulus is not exactly 3072 bits long.
    RsaModulusSize {
        /// Bit length of the stored modulus.
        bits: u32,
    },
    /// The RSA public exponent is rejected by `VerifyOptions::required_rsa_exponent`.
    RsaExponentNotAllowed(u32),
    /// The precomputed `M'` does not satisfy `N * M' == -1 (mod 2^32)`.
    RsaMPrimeMismatch,
    /// The precomputed `R` field is not `2^6144 mod N`.
    RsaRInverseMismatch,
    /// The `rsa` crate rejected the public key (even modulus, `e >= n`, ...).
    RsaKeyRejected,
    /// The ECDSA public key is not a valid P-256 point.
    EcdsaKeyRejected,
    /// The signature does not verify for this key and image digest.
    SignatureInvalid,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: need {needed} bytes, got {available}")
            }
            Self::BadMagic(b) => write!(f, "bad signature block magic 0x{b:02x}"),
            Self::CrcMismatch { stored, computed } => write!(
                f,
                "signature block crc mismatch: stored 0x{stored:08x}, computed 0x{computed:08x}"
            ),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported signature block version 0x{v:02x}")
            }
            Self::UnsupportedCurve(c) => write!(f, "unsupported ecdsa curve id {c}"),
            Self::SchemeNotEnabled(s) => write!(f, "{s} support is not enabled"),
            Self::ImageNotSectorAligned { len } => {
                write!(f, "image length {len} is not a multiple of 4096")
            }
            Self::ImageDigestMismatch => f.write_str("image digest mismatch"),
            Self::KeyDigestMismatch => f.write_str("public key digest mismatch"),
            Self::InvalidEfuseDigestLength(len) => {
                write!(f, "efuse key digest must be 32 or 16 bytes, got {len}")
            }
            Self::NoTrustedBlock => f.write_str("no signature block with a trusted key"),
            Self::RsaModulusSize { bits } => {
                write!(f, "rsa modulus is {bits} bits, expected 3072")
            }
            Self::RsaExponentNotAllowed(e) => write!(f, "rsa exponent {e} not allowed"),
            Self::RsaMPrimeMismatch => f.write_str("rsa precomputed M' inconsistent with modulus"),
            Self::RsaRInverseMismatch => {
                f.write_str("rsa precomputed R inconsistent with modulus")
            }
            Self::RsaKeyRejected => f.write_str("rsa public key rejected"),
            Self::EcdsaKeyRejected => f.write_str("ecdsa public key rejected"),
            Self::SignatureInvalid => f.write_str("signature verification failed"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_samples() {
        assert_eq!(Error::BadMagic(0xff).to_string(), "bad signature block magic 0xff");
        assert_eq!(
            Error::CrcMismatch { stored: 1, computed: 0xabcd }.to_string(),
            "signature block crc mismatch: stored 0x00000001, computed 0x0000abcd"
        );
        assert_eq!(
            Error::SchemeNotEnabled(Scheme::EcdsaP256).to_string(),
            "ECDSA P-256 support is not enabled"
        );
        assert_eq!(
            Error::RsaModulusSize { bits: 3071 }.to_string(),
            "rsa modulus is 3071 bits, expected 3072"
        );
        assert_eq!(
            Error::ImageNotSectorAligned { len: 5 }.to_string(),
            "image length 5 is not a multiple of 4096"
        );
    }
}
