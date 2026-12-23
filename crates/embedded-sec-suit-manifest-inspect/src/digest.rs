//! SUIT_Digest (§10) and the optional comparison with a computed digest.

use core::fmt;

use crate::cbor::Value;
use crate::error::Error;
use crate::names::DigestAlgorithm;

/// A SUIT_Digest: algorithm identifier and digest bytes. `Debug` prints the
/// length instead of the bytes: with a damaged length they can be other data.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SuitDigest<'a> {
    algorithm: DigestAlgorithm,
    bytes: &'a [u8],
    extended: bool,
}

impl<'a> SuitDigest<'a> {
    /// `value` must be the digest array itself, not its byte string wrapper.
    pub(crate) fn read(value: Value<'a>) -> Result<Self, Error> {
        let mut items = value.array().ok_or(value.unexpected("digest array"))?;
        let algorithm = items.next().ok_or(value.unexpected("digest algorithm"))?;
        let bytes = items.next().ok_or(value.unexpected("digest bytes"))?;
        Ok(Self {
            algorithm: DigestAlgorithm::from_code(
                algorithm.int().ok_or(algorithm.unexpected("digest algorithm integer"))?,
            ),
            bytes: bytes.blob().ok_or(bytes.unexpected("digest byte string"))?.content,
            extended: items.next().is_some(),
        })
    }

    /// Algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        self.algorithm
    }

    /// Digest bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Elements follow the digest bytes. Their meaning is not known here, so
    /// such a digest is never compared.
    #[must_use]
    pub const fn has_extensions(&self) -> bool {
        self.extended
    }

    /// Compares the length with the algorithm; `None` for an unknown one.
    #[must_use]
    pub fn length_fits(&self) -> Option<bool> {
        self.algorithm.digest_len().map(|len| len == self.bytes.len())
    }

    /// Compares with the digest of `encoded`, the byte string with its header.
    pub(crate) fn check(&self, encoded: &[u8]) -> DigestCheck {
        if self.extended {
            return DigestCheck::NotChecked(NotCheckedReason::Extensions);
        }
        compute(self.algorithm, encoded, self.bytes)
    }
}

impl fmt::Debug for SuitDigest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuitDigest")
            .field("algorithm", &self.algorithm)
            .field("len", &self.bytes.len())
            .field("extended", &self.extended)
            .finish()
    }
}

/// Result of comparing a digest. It says nothing about the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestCheck {
    /// The computed digest is the stated one.
    Matches,
    /// The computed digest differs.
    Mismatch,
    /// Nothing was compared.
    NotChecked(NotCheckedReason),
}

/// Why a digest was not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotCheckedReason {
    /// The crate was built without the `sha2` feature.
    FeatureDisabled,
    /// Not one of SHA-256, SHA-384 and SHA-512.
    UnsupportedAlgorithm,
    /// The digest has extension elements.
    Extensions,
    /// There is no digest, or nothing it could be compared with.
    NothingToCompare,
}

#[cfg(feature = "sha2")]
fn compute(algorithm: DigestAlgorithm, data: &[u8], stated: &[u8]) -> DigestCheck {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    let same = match algorithm {
        DigestAlgorithm::Sha256 => Sha256::digest(data).as_slice() == stated,
        DigestAlgorithm::Sha384 => Sha384::digest(data).as_slice() == stated,
        DigestAlgorithm::Sha512 => Sha512::digest(data).as_slice() == stated,
        _ => return DigestCheck::NotChecked(NotCheckedReason::UnsupportedAlgorithm),
    };
    if same {
        DigestCheck::Matches
    } else {
        DigestCheck::Mismatch
    }
}

#[cfg(not(feature = "sha2"))]
fn compute(algorithm: DigestAlgorithm, _data: &[u8], _stated: &[u8]) -> DigestCheck {
    DigestCheck::NotChecked(match algorithm {
        DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512 => {
            NotCheckedReason::FeatureDisabled
        }
        _ => NotCheckedReason::UnsupportedAlgorithm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{open, EncodingNotes};
    use crate::error::Part;
    use std::vec;

    fn read(data: &[u8]) -> Result<SuitDigest<'_>, Error> {
        let mut notes = EncodingNotes::default();
        SuitDigest::read(open(data, 0, Part::Authentication, &mut notes)?)
    }

    #[test]
    fn reads_algorithm_and_bytes() {
        // [-16, h'AABB']
        let digest = read(&[0x82, 0x2F, 0x42, 0xAA, 0xBB]).unwrap();
        assert_eq!(digest.algorithm(), DigestAlgorithm::Sha256);
        assert_eq!(digest.bytes(), [0xAA, 0xBB]);
        assert_eq!(digest.length_fits(), Some(false));
        assert!(!digest.has_extensions());
        // [-14, h'', 0]: SHA-1 is not in the draft's list.
        let digest = read(&[0x83, 0x2D, 0x40, 0x00]).unwrap();
        assert_eq!(digest.algorithm(), DigestAlgorithm::Unknown(-14));
        assert_eq!(digest.length_fits(), None);
        assert_eq!(
            digest.check(&[]),
            DigestCheck::NotChecked(NotCheckedReason::Extensions)
        );
    }

    #[test]
    fn wrong_shapes_are_errors() {
        for data in [
            &[0x80][..],
            &[0x81, 0x2F],
            &[0x82, 0x2F, 0x00],
            &[0x82, 0x40, 0x40],
            &[0xA0],
        ] {
            assert!(read(data).is_err());
        }
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn compares_with_sha2() {
        use sha2::{Digest, Sha384};
        let mut data = vec![0x82, 0x38, 0x2A, 0x58, 48]; // [-43, 48 bytes]
        data.extend(Sha384::digest(b"abc"));
        let digest = read(&data).unwrap();
        assert_eq!(digest.length_fits(), Some(true));
        assert_eq!(digest.check(b"abc"), DigestCheck::Matches);
        assert_eq!(digest.check(b"abd"), DigestCheck::Mismatch);
    }

    #[test]
    fn shake_is_never_checked() {
        let mut data = vec![0x82, 0x31, 0x58, 32]; // [-18, 32 bytes]
        data.extend([0_u8; 32]);
        assert_eq!(
            read(&data).unwrap().check(b""),
            DigestCheck::NotChecked(NotCheckedReason::UnsupportedAlgorithm)
        );
    }
}
