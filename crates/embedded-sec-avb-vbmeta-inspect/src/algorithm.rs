//! Signature algorithms of the header and hash algorithms of the descriptors.

/// Algorithm that the header names. That a signature is there does not mean that it is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// 0: not signed.
    None,
    /// 1: SHA-256, RSA with 2048 bits.
    Sha256Rsa2048,
    /// 2: SHA-256, RSA with 4096 bits.
    Sha256Rsa4096,
    /// 3: SHA-256, RSA with 8192 bits.
    Sha256Rsa8192,
    /// 4: SHA-512, RSA with 2048 bits.
    Sha512Rsa2048,
    /// 5: SHA-512, RSA with 4096 bits.
    Sha512Rsa4096,
    /// 6: SHA-512, RSA with 8192 bits.
    Sha512Rsa8192,
    /// 7: ML-DSA-65, since AVB 1.4.
    MlDsa65,
    /// 8: ML-DSA-87, since AVB 1.4.
    MlDsa87,
    /// A value that is not known here.
    Unknown(u32),
}

impl Algorithm {
    pub(crate) const fn from_raw(value: u32) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Sha256Rsa2048,
            2 => Self::Sha256Rsa4096,
            3 => Self::Sha256Rsa8192,
            4 => Self::Sha512Rsa2048,
            5 => Self::Sha512Rsa4096,
            6 => Self::Sha512Rsa8192,
            7 => Self::MlDsa65,
            8 => Self::MlDsa87,
            other => Self::Unknown(other),
        }
    }

    /// Lengths of hash, signature and public key in bytes. `None` for an unknown algorithm.
    #[must_use]
    pub const fn lengths(self) -> Option<AlgorithmLengths> {
        let (hash, signature, public_key) = match self {
            Self::None => (0, 0, 0),
            Self::Sha256Rsa2048 => (32, 256, 520),
            Self::Sha256Rsa4096 => (32, 512, 1032),
            Self::Sha256Rsa8192 => (32, 1024, 2056),
            Self::Sha512Rsa2048 => (64, 256, 520),
            Self::Sha512Rsa4096 => (64, 512, 1032),
            Self::Sha512Rsa8192 => (64, 1024, 2056),
            Self::MlDsa65 => (0, 3309, 1956),
            Self::MlDsa87 => (0, 4627, 2596),
            Self::Unknown(_) => return None,
        };
        Some(AlgorithmLengths { hash, signature, public_key })
    }
}

/// Lengths in bytes that belong to an [`Algorithm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AlgorithmLengths {
    /// Hash in the authentication block. 0 for ML-DSA, which signs the data itself.
    pub hash: usize,
    /// Signature in the authentication block.
    pub signature: usize,
    /// Public key in the AVB format.
    pub public_key: usize,
}

/// Hash algorithm that a hash or hashtree descriptor names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashName {
    /// `sha1`: collisions are practical.
    Sha1,
    /// `sha256`.
    Sha256,
    /// `sha384`.
    Sha384,
    /// `sha512`.
    Sha512,
    /// `sha3-256`.
    Sha3_256,
    /// `sha3-384`.
    Sha3_384,
    /// `sha3-512`.
    Sha3_512,
    /// `blake2b-256`.
    Blake2b256,
    /// `blake2b-512`.
    Blake2b512,
    /// `blake2s-256`.
    Blake2s256,
    /// A name that is not known here. The name itself is not kept: it is text from the image.
    Unknown,
}

impl HashName {
    /// Reads the field like libavb: up to the first NUL, case-sensitive.
    pub(crate) fn from_field(field: &[u8]) -> Self {
        match field.split(|b| *b == 0).next().unwrap_or(field) {
            b"sha1" => Self::Sha1,
            b"sha256" => Self::Sha256,
            b"sha384" => Self::Sha384,
            b"sha512" => Self::Sha512,
            b"sha3-256" => Self::Sha3_256,
            b"sha3-384" => Self::Sha3_384,
            b"sha3-512" => Self::Sha3_512,
            b"blake2b-256" => Self::Blake2b256,
            b"blake2b-512" => Self::Blake2b512,
            b"blake2s-256" => Self::Blake2s256,
            _ => Self::Unknown,
        }
    }

    /// Length of a digest in bytes. `None` for an unknown algorithm.
    #[must_use]
    pub const fn digest_len(self) -> Option<usize> {
        match self {
            Self::Sha1 => Some(20),
            Self::Sha256 | Self::Sha3_256 | Self::Blake2b256 | Self::Blake2s256 => Some(32),
            Self::Sha384 | Self::Sha3_384 => Some(48),
            Self::Sha512 | Self::Sha3_512 | Self::Blake2b512 => Some(64),
            Self::Unknown => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_key_lengths_follow_the_format() {
        // Two numbers of 4 bytes, then modulus and R^2 mod n.
        for (raw, bits) in [(1, 2048), (2, 4096), (3, 8192), (4, 2048), (5, 4096), (6, 8192)] {
            let lengths = Algorithm::from_raw(raw).lengths().unwrap();
            assert_eq!(lengths.public_key, 8 + 2 * bits / 8);
            assert_eq!(lengths.signature, bits / 8);
            assert_eq!(lengths.hash, if raw < 4 { 32 } else { 64 });
        }
        assert_eq!(Algorithm::from_raw(9), Algorithm::Unknown(9));
        assert_eq!(Algorithm::from_raw(9).lengths(), None);
    }

    #[test]
    fn hash_names_are_exact() {
        assert_eq!(HashName::from_field(b"sha256\0\0"), HashName::Sha256);
        assert_eq!(HashName::from_field(b"sha256\0x"), HashName::Sha256);
        assert_eq!(HashName::from_field(b"sha256"), HashName::Sha256);
        for name in [&b"SHA256\0"[..], b"sha2", b"sha256 \0", b"\0sha256", b"", b"md5"] {
            assert_eq!(HashName::from_field(name), HashName::Unknown);
        }
    }
}
