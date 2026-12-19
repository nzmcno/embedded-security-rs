//! Classification of TLS SignatureScheme code points.
//!
//! Named values were checked on 2026-12-19 against the IANA "TLS
//! SignatureScheme" registry
//! (<https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv>).
//! Values the registry lists as "Reserved for backward compatibility" are
//! TLS 1.2 `SignatureAndHashAlgorithm` pairs: high octet = hash
//! (md5 = 1, sha1 = 2, sha224 = 3, sha256 = 4, sha384 = 5, sha512 = 6),
//! low octet = signature (rsa = 1, dsa = 2, ecdsa = 3), per RFC 5246
//! §7.4.1.4.1. RFC 9155 deprecates MD5 and SHA-1 in TLS 1.2 signatures.

use crate::cipher::IanaRecommendation;

/// Hash used by a signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SchemeHash {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// Hash is intrinsic to the algorithm (EdDSA, ML-DSA).
    Intrinsic,
    /// Not classified.
    Unknown,
}

impl SchemeHash {
    /// `true` for MD5 and SHA-1.
    #[must_use]
    pub const fn is_weak(self) -> bool {
        matches!(self, Self::Md5 | Self::Sha1)
    }
}

/// Classification of a signature scheme code point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SignatureSchemeInfo {
    /// Code point.
    pub code: u16,
    /// IANA name, a descriptive name for TLS 1.2 legacy pairs, or `"UNKNOWN"`.
    pub name: &'static str,
    /// Hash.
    pub hash: SchemeHash,
    /// `true` for TLS 1.2 `SignatureAndHashAlgorithm` pairs that TLS 1.3
    /// does not define.
    pub legacy_tls12_pair: bool,
    /// IANA "Recommended" value (`Unknown` for legacy pairs and unknowns).
    pub iana: IanaRecommendation,
}

use IanaRecommendation as R;
use SchemeHash as H;

const fn e(code: u16, name: &'static str, hash: SchemeHash, legacy_tls12_pair: bool, iana: IanaRecommendation) -> SignatureSchemeInfo {
    SignatureSchemeInfo {
        code,
        name,
        hash,
        legacy_tls12_pair,
        iana,
    }
}

const N: R = R::NotRecommended;
const Y: R = R::Recommended;
const U: R = R::Unknown;

/// Classified subset, sorted by code point.
static SCHEMES: &[SignatureSchemeInfo] = &[
    e(0x0101, "md5_rsa (tls1.2 pair)", H::Md5, true, U),
    e(0x0102, "md5_dsa (tls1.2 pair)", H::Md5, true, U),
    e(0x0103, "md5_ecdsa (tls1.2 pair)", H::Md5, true, U),
    e(0x0201, "rsa_pkcs1_sha1", H::Sha1, false, N),
    e(0x0202, "sha1_dsa (tls1.2 pair)", H::Sha1, true, U),
    e(0x0203, "ecdsa_sha1", H::Sha1, false, N),
    e(0x0301, "sha224_rsa (tls1.2 pair)", H::Sha224, true, U),
    e(0x0302, "sha224_dsa (tls1.2 pair)", H::Sha224, true, U),
    e(0x0303, "sha224_ecdsa (tls1.2 pair)", H::Sha224, true, U),
    e(0x0401, "rsa_pkcs1_sha256", H::Sha256, false, Y),
    e(0x0402, "sha256_dsa (tls1.2 pair)", H::Sha256, true, U),
    e(0x0403, "ecdsa_secp256r1_sha256", H::Sha256, false, Y),
    e(0x0501, "rsa_pkcs1_sha384", H::Sha384, false, Y),
    e(0x0502, "sha384_dsa (tls1.2 pair)", H::Sha384, true, U),
    e(0x0503, "ecdsa_secp384r1_sha384", H::Sha384, false, Y),
    e(0x0601, "rsa_pkcs1_sha512", H::Sha512, false, Y),
    e(0x0602, "sha512_dsa (tls1.2 pair)", H::Sha512, true, U),
    e(0x0603, "ecdsa_secp521r1_sha512", H::Sha512, false, Y),
    e(0x0804, "rsa_pss_rsae_sha256", H::Sha256, false, Y),
    e(0x0805, "rsa_pss_rsae_sha384", H::Sha384, false, Y),
    e(0x0806, "rsa_pss_rsae_sha512", H::Sha512, false, Y),
    e(0x0807, "ed25519", H::Intrinsic, false, Y),
    e(0x0808, "ed448", H::Intrinsic, false, Y),
    e(0x0809, "rsa_pss_pss_sha256", H::Sha256, false, Y),
    e(0x080A, "rsa_pss_pss_sha384", H::Sha384, false, Y),
    e(0x080B, "rsa_pss_pss_sha512", H::Sha512, false, Y),
    e(0x081A, "ecdsa_brainpoolP256r1tls13_sha256", H::Sha256, false, N),
    e(0x081B, "ecdsa_brainpoolP384r1tls13_sha384", H::Sha384, false, N),
    e(0x081C, "ecdsa_brainpoolP512r1tls13_sha512", H::Sha512, false, N),
    e(0x0904, "mldsa44", H::Intrinsic, false, N),
    e(0x0905, "mldsa65", H::Intrinsic, false, N),
    e(0x0906, "mldsa87", H::Intrinsic, false, N),
];

/// Classifies a signature scheme code point.
#[must_use]
pub fn classify_signature_scheme(code: u16) -> SignatureSchemeInfo {
    match SCHEMES.binary_search_by_key(&code, |x| x.code) {
        Ok(i) => match SCHEMES.get(i) {
            Some(info) => *info,
            None => e(code, "UNKNOWN", H::Unknown, false, U),
        },
        Err(_) => e(code, "UNKNOWN", H::Unknown, false, U),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted() {
        for pair in SCHEMES.windows(2) {
            assert!(pair[0].code < pair[1].code);
        }
    }

    #[test]
    fn weak_and_strong() {
        assert!(classify_signature_scheme(0x0201).hash.is_weak());
        assert!(classify_signature_scheme(0x0101).hash.is_weak());
        assert!(!classify_signature_scheme(0x0804).hash.is_weak());
        assert!(!classify_signature_scheme(0x0807).hash.is_weak());
        assert_eq!(classify_signature_scheme(0xFEFE).hash, SchemeHash::Unknown);
    }
}
