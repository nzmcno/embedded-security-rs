//! Algorithm names of hash nodes, signature nodes and keys.
//!
//! Names are compared exactly, letter case included, as U-Boot does.

use core::fmt;

use crate::text::Name;

/// How much a hash is worth when a signature depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashStrength {
    /// SHA-256, SHA-384 or SHA-512.
    Strong,
    /// MD5 (RFC 6151) or SHA-1 (NIST SP 800-131A Rev. 2, for signatures).
    Weak,
    /// A CRC. Anybody can make other data with the same value.
    Checksum,
    /// This crate has no opinion on the algorithm, or does not know it.
    NotJudged,
}

/// Algorithm of a hash node, or the hash part of a signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm<'a> {
    /// `crc8`. Known to U-Boot, not in the FIT specification.
    Crc8,
    /// `crc16-ccitt`.
    Crc16Ccitt,
    /// `crc32`.
    Crc32,
    /// `md5`.
    Md5,
    /// `sha1`.
    Sha1,
    /// `sha256`.
    Sha256,
    /// `sha384`.
    Sha384,
    /// `sha512`.
    Sha512,
    /// `sm3_256`. Known to U-Boot, not in the FIT specification.
    Sm3,
    /// Any other name.
    Other(Name<'a>),
}

impl<'a> HashAlgorithm<'a> {
    pub(crate) fn from_name(name: Name<'a>) -> Self {
        match name.as_bytes() {
            b"crc8" => Self::Crc8,
            b"crc16-ccitt" => Self::Crc16Ccitt,
            b"crc32" => Self::Crc32,
            b"md5" => Self::Md5,
            b"sha1" => Self::Sha1,
            b"sha256" => Self::Sha256,
            b"sha384" => Self::Sha384,
            b"sha512" => Self::Sha512,
            b"sm3_256" => Self::Sm3,
            _ => Self::Other(name),
        }
    }

    /// Length of the hash value in bytes. `None` for an unknown algorithm.
    #[must_use]
    pub const fn value_len(&self) -> Option<usize> {
        Some(match self {
            Self::Crc8 => 1,
            Self::Crc16Ccitt => 2,
            Self::Crc32 => 4,
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sm3 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
            Self::Other(_) => return None,
        })
    }

    /// The judgement used for findings.
    #[must_use]
    pub const fn strength(&self) -> HashStrength {
        match self {
            Self::Sha256 | Self::Sha384 | Self::Sha512 => HashStrength::Strong,
            Self::Md5 | Self::Sha1 => HashStrength::Weak,
            Self::Crc8 | Self::Crc16Ccitt | Self::Crc32 => HashStrength::Checksum,
            Self::Sm3 | Self::Other(_) => HashStrength::NotJudged,
        }
    }
}

impl fmt::Display for HashAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Crc8 => "crc8",
            Self::Crc16Ccitt => "crc16-ccitt",
            Self::Crc32 => "crc32",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sm3 => "sm3_256",
            Self::Other(name) => return fmt::Display::fmt(name, f),
        };
        f.write_str(text)
    }
}

/// The public-key part of a signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyAlgorithm<'a> {
    /// `rsaNNNN` with the modulus length in bits. U-Boot knows 2048, 3072 and 4096.
    Rsa(u32),
    /// `ecdsa256`.
    Ecdsa256,
    /// `ecdsa384`.
    Ecdsa384,
    /// `ecdsa521`, also written `secp521r1`.
    Ecdsa521,
    /// Any other name.
    Other(Name<'a>),
}

impl<'a> PublicKeyAlgorithm<'a> {
    fn from_name(name: Name<'a>) -> Self {
        match name.as_bytes() {
            b"ecdsa256" => Self::Ecdsa256,
            b"ecdsa384" => Self::Ecdsa384,
            b"ecdsa521" | b"secp521r1" => Self::Ecdsa521,
            other => match other.strip_prefix(b"rsa").and_then(modulus_bits) {
                Some(bits) => Self::Rsa(bits),
                None => Self::Other(name),
            },
        }
    }
}

/// One to five digits without a leading zero.
fn modulus_bits(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.len() > 5 || digits.first() == Some(&b'0') {
        return None;
    }
    digits.iter().try_fold(0u32, |value, digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + u32::from(*digit - b'0'))
    })
}

impl fmt::Display for PublicKeyAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa(bits) => write!(f, "rsa{bits}"),
            Self::Ecdsa256 => f.write_str("ecdsa256"),
            Self::Ecdsa384 => f.write_str("ecdsa384"),
            Self::Ecdsa521 => f.write_str("ecdsa521"),
            Self::Other(name) => fmt::Display::fmt(name, f),
        }
    }
}

/// Algorithm of a signature or key, such as `sha256,rsa2048`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureAlgorithm<'a> {
    /// The part before the first comma.
    pub hash: HashAlgorithm<'a>,
    /// The part after the first comma.
    pub public_key: PublicKeyAlgorithm<'a>,
}

impl<'a> SignatureAlgorithm<'a> {
    /// `None` if there is no comma.
    pub(crate) fn from_name(name: Name<'a>) -> Option<Self> {
        let bytes = name.as_bytes();
        let comma = bytes.iter().position(|byte| *byte == b',')?;
        Some(Self {
            hash: HashAlgorithm::from_name(Name::new(bytes.get(..comma)?)),
            public_key: PublicKeyAlgorithm::from_name(Name::new(bytes.get(comma + 1..)?)),
        })
    }
}

impl fmt::Display for SignatureAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{}", self.hash, self.public_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn parse(text: &str) -> Option<SignatureAlgorithm<'_>> {
        SignatureAlgorithm::from_name(Name::new(text.as_bytes()))
    }

    #[test]
    fn signature_algorithms() {
        let algorithm = parse("sha256,rsa2048").unwrap();
        assert_eq!(algorithm.hash, HashAlgorithm::Sha256);
        assert_eq!(algorithm.public_key, PublicKeyAlgorithm::Rsa(2048));
        assert_eq!(algorithm.to_string(), "sha256,rsa2048");
        assert_eq!(parse("sha512,secp521r1").unwrap().public_key, PublicKeyAlgorithm::Ecdsa521);
        assert_eq!(parse("sha256"), None);
        assert!(matches!(
            parse(",").unwrap(),
            SignatureAlgorithm {
                hash: HashAlgorithm::Other(_),
                public_key: PublicKeyAlgorithm::Other(_),
            }
        ));
    }

    #[test]
    fn names_are_compared_exactly() {
        for text in ["SHA256,rsa2048", " sha256,rsa2048"] {
            assert!(matches!(parse(text).unwrap().hash, HashAlgorithm::Other(_)), "{text}");
        }
        for text in ["rsa", "rsa02048", "rsa2048 ", "RSA2048", "rsa123456", "rsa2048,x", "ecdsa"] {
            let name = Name::new(text.as_bytes());
            assert_eq!(PublicKeyAlgorithm::from_name(name), PublicKeyAlgorithm::Other(name));
        }
    }

    #[test]
    fn lengths_and_strengths() {
        let cases = [
            ("crc32", Some(4), HashStrength::Checksum),
            ("crc16-ccitt", Some(2), HashStrength::Checksum),
            ("md5", Some(16), HashStrength::Weak),
            ("sha1", Some(20), HashStrength::Weak),
            ("sha256", Some(32), HashStrength::Strong),
            ("sha384", Some(48), HashStrength::Strong),
            ("sha512", Some(64), HashStrength::Strong),
            ("sm3_256", Some(32), HashStrength::NotJudged),
            ("sha3-256", None, HashStrength::NotJudged),
        ];
        for (text, len, strength) in cases {
            let algorithm = HashAlgorithm::from_name(Name::new(text.as_bytes()));
            assert_eq!(algorithm.value_len(), len, "{text}");
            assert_eq!(algorithm.strength(), strength, "{text}");
            assert_eq!(algorithm.to_string(), text);
        }
    }
}
