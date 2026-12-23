//! Public keys in the AVB format, and the digests of the published test keys.

use crate::bytes::{be32, is_blank};
use crate::finding::Finding;

/// A test key from the AVB source code. Anyone can sign with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TestKey {
    /// `testkey_rsa2048`.
    Rsa2048,
    /// `testkey_rsa2048_2`.
    Rsa2048Second,
    /// `testkey_rsa4096`: the key of default builds of the Android Open Source Project.
    Rsa4096,
    /// `testkey_rsa8192`.
    Rsa8192,
    /// `testkey_cert_psk`: the product signing key of the `libavb_cert` tests.
    CertPsk,
}

/// SHA-256 digests of the keys in the AVB format. Origin and method: `docs/design.md`.
const TEST_KEYS: [(TestKey, [u8; 32]); 5] = [
    (
        TestKey::Rsa2048,
        [
            0x22, 0xde, 0x39, 0x94, 0x53, 0x21, 0x96, 0xf6, 0x1c, 0x03, 0x9e, 0x90, 0x26, 0x0d,
            0x78, 0xa9, 0x3a, 0x4c, 0x57, 0x36, 0x2c, 0x7e, 0x78, 0x9b, 0xe9, 0x28, 0x03, 0x6e,
            0x80, 0xb7, 0x7c, 0x8c,
        ],
    ),
    (
        TestKey::Rsa2048Second,
        [
            0x2b, 0xed, 0x47, 0x45, 0x1b, 0xc6, 0x98, 0xe9, 0xe8, 0x2d, 0x92, 0xa6, 0x66, 0x8b,
            0xd0, 0x3a, 0xb6, 0xcf, 0x8d, 0xd1, 0xa1, 0x44, 0x34, 0x1c, 0xb7, 0xf4, 0x26, 0xf2,
            0x0b, 0x28, 0x79, 0xcf,
        ],
    ),
    (
        TestKey::Rsa4096,
        [
            0x77, 0x28, 0xe3, 0x0f, 0x50, 0xbf, 0xa5, 0xce, 0xa1, 0x65, 0xf4, 0x73, 0x17, 0x5a,
            0x08, 0x80, 0x3f, 0x6a, 0x83, 0x46, 0x64, 0x2b, 0x5a, 0xa1, 0x09, 0x13, 0xe9, 0xd9,
            0xe6, 0xde, 0xfe, 0xf6,
        ],
    ),
    (
        TestKey::Rsa8192,
        [
            0xe1, 0x5e, 0x23, 0x65, 0x46, 0x9c, 0xe6, 0x72, 0xa9, 0x1d, 0x02, 0xcc, 0x8d, 0x9c,
            0x2f, 0x29, 0xb7, 0x87, 0x48, 0x1e, 0x57, 0x4d, 0x3b, 0x56, 0xac, 0x77, 0x41, 0x53,
            0xd7, 0xce, 0xd6, 0x14,
        ],
    ),
    (
        TestKey::CertPsk,
        [
            0x7e, 0xc0, 0x2e, 0xe1, 0xbe, 0x69, 0x63, 0x66, 0xf3, 0xfa, 0x91, 0x24, 0x0a, 0x8e,
            0xc6, 0x81, 0x25, 0xc4, 0x14, 0x5d, 0x69, 0x8f, 0x59, 0x7a, 0xa2, 0xb3, 0x46, 0x4b,
            0x59, 0xca, 0x7f, 0xc3,
        ],
    ),
];

/// Looks up the SHA-256 digest of a public key **in the AVB format**, so of
/// [`crate::VbmetaImage::public_key`] or [`crate::ChainPartitionDescriptor::public_key`], among the
/// published AVB test keys.
///
/// With the feature `sha2`, [`crate::assess()`] does this itself. `None` does not mean that a key
/// is secret: the table knows five RSA keys, no ML-DSA keys and no keys of vendors.
#[must_use]
pub fn published_test_key(sha256: &[u8; 32]) -> Option<TestKey> {
    TEST_KEYS.iter().find(|(_, digest)| digest == sha256).map(|(key, _)| *key)
}

/// Lengths of the RSA keys that the format knows.
const RSA_LENGTHS: [usize; 3] = [520, 1032, 2056];
/// Lengths of the ML-DSA keys that the format knows.
const ML_DSA_LENGTHS: [usize; 2] = [1956, 2596];

/// Judges size and form of a key. `expected` is the length that belongs to the algorithm, if it is
/// known.
pub(crate) fn key_problem(key: &[u8], expected: Option<usize>) -> Option<Finding> {
    let len = key.len();
    let known = RSA_LENGTHS.contains(&len) || ML_DSA_LENGTHS.contains(&len);
    if len == 0 {
        Some(Finding::KeyMissing)
    } else if !known || expected.is_some_and(|expected| expected != len) {
        Some(Finding::KeySize)
    } else if is_well_formed(key) {
        None
    } else {
        Some(Finding::KeyMalformed)
    }
}

fn is_well_formed(key: &[u8]) -> bool {
    if RSA_LENGTHS.contains(&key.len()) {
        rsa_is_well_formed(key).unwrap_or(false)
    } else {
        ml_dsa_is_well_formed(key).unwrap_or(false)
    }
}

/// Number of bits, -1/n mod 2^32, n, R^2 mod n. The last one is not checked.
fn rsa_is_well_formed(key: &[u8]) -> Option<bool> {
    let bits = usize::try_from(be32(key, 0)?).ok()?;
    let n0inv = be32(key, 4)?;
    let modulus_len = key.len().checked_sub(8)?.checked_div(2)?;
    let modulus = key.get(8..)?.get(..modulus_len)?;
    let low = u32::from_be_bytes(*modulus.last_chunk::<4>()?);
    let high = *modulus.first()?;
    // An even modulus has no inverse, so the multiplication finds it too.
    Some(
        bits == modulus_len.checked_mul(8)?
            && high & 0x80 != 0
            && low.wrapping_mul(n0inv) == u32::MAX,
    )
}

/// Length, then the key.
fn ml_dsa_is_well_formed(key: &[u8]) -> Option<bool> {
    let stated = usize::try_from(be32(key, 0)?).ok()?;
    let contents = key.get(4..)?;
    Some(stated == contents.len() && !is_blank(contents))
}

/// Result of the comparison with the published test keys.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestKeyCheck {
    /// Feature `sha2` is off, or the table has no keys of this type.
    NotChecked,
    #[cfg(feature = "sha2")]
    Published,
    #[cfg(feature = "sha2")]
    NotInTable,
}

#[cfg(feature = "sha2")]
pub(crate) fn check_test_key(key: &[u8]) -> TestKeyCheck {
    use sha2::{Digest, Sha256};
    if !RSA_LENGTHS.contains(&key.len()) {
        return TestKeyCheck::NotChecked;
    }
    let digest: [u8; 32] = Sha256::digest(key).into();
    if published_test_key(&digest).is_some() {
        TestKeyCheck::Published
    } else {
        TestKeyCheck::NotInTable
    }
}

#[cfg(not(feature = "sha2"))]
pub(crate) fn check_test_key(_key: &[u8]) -> TestKeyCheck {
    TestKeyCheck::NotChecked
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// Invented key in the right format. The modulus ends with 1, whose inverse is 1, so that
    /// n0inv = -1 = 0xFFFFFFFF.
    fn rsa2048() -> Vec<u8> {
        let mut key = vec![0, 0, 0x08, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
        key.extend([0xC5; 252]);
        key.extend([0, 0, 0, 1]);
        key.extend([0x11; 256]);
        key
    }

    #[test]
    fn a_consistent_rsa_key_has_no_problem() {
        assert_eq!(rsa2048().len(), 520);
        assert_eq!(key_problem(&rsa2048(), Some(520)), None);
        assert_eq!(key_problem(&rsa2048(), None), None);
        // 3 * 0x55555555 = 0xFFFFFFFF.
        let mut key = rsa2048();
        key[263] = 3;
        key[4..8].copy_from_slice(&[0x55; 4]);
        assert_eq!(key_problem(&key, None), None);
    }

    #[test]
    fn damaged_keys_are_noticed() {
        assert_eq!(key_problem(&[], None), Some(Finding::KeyMissing));
        assert_eq!(key_problem(&[0; 519], None), Some(Finding::KeySize));
        assert_eq!(key_problem(&rsa2048(), Some(1032)), Some(Finding::KeySize));
        assert_eq!(key_problem(&[0; 520], None), Some(Finding::KeyMalformed));
        // Stated number of bits, inverse, highest bit, lowest bit.
        for (position, value) in [(2, 0x10), (7, 0xFE), (8, 0x45), (263, 2)] {
            let mut key = rsa2048();
            key[position] = value;
            assert_eq!(key_problem(&key, None), Some(Finding::KeyMalformed));
        }
    }

    #[test]
    fn ml_dsa_keys_state_their_length() {
        let mut key = vec![0, 0, 0x07, 0xA0]; // 1952
        key.extend([0x22; 1952]);
        assert_eq!(key_problem(&key, Some(1956)), None);
        key[3] = 0xA1;
        assert_eq!(key_problem(&key, None), Some(Finding::KeyMalformed));
        key[3] = 0xA0;
        key[4..].fill(0);
        assert_eq!(key_problem(&key, None), Some(Finding::KeyMalformed));
    }

    #[test]
    fn the_table_has_no_duplicates() {
        for (index, (key, digest)) in TEST_KEYS.iter().enumerate() {
            assert_eq!(published_test_key(digest), Some(*key));
            assert!(TEST_KEYS[index + 1..].iter().all(|(_, other)| other != digest));
        }
        assert_eq!(published_test_key(&[0; 32]), None);
    }
}
