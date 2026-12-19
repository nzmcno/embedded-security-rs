//! Classification of TLS Supported Groups (named groups).
//!
//! Code points, names and the "Recommended" column were checked on
//! 2026-12-19 against the IANA "TLS Supported Groups" registry
//! (<https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv>);
//! definitions in RFC 8422 §5.1.1, RFC 7027, RFC 8734, RFC 7919 and the
//! ML-KEM / hybrid entries listed there.

use crate::cipher::IanaRecommendation;

/// Family of a named group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GroupFamily {
    /// SEC 2 prime-field curve (secp*).
    EcPrime,
    /// SEC 2 binary-field curve (sect*).
    EcBinary,
    /// Brainpool curve.
    Brainpool,
    /// X25519 / X448.
    Montgomery,
    /// RFC 7919 finite-field DH group.
    Ffdhe,
    /// Pure ML-KEM.
    MlKem,
    /// Hybrid of an elliptic-curve group and ML-KEM.
    HybridMlKem,
    /// `arbitrary_explicit_*_curves`.
    ExplicitCurves,
    /// Not in this crate's table.
    Unknown,
}

/// Classification of a named group code point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NamedGroupInfo {
    /// IANA code point.
    pub code: u16,
    /// IANA description, or `"UNKNOWN"`.
    pub name: &'static str,
    /// Family.
    pub family: GroupFamily,
    /// Size used for policy comparison: curve field size for EC groups
    /// (X25519 counted as 256, X448 as 448, i.e. comparable prime-curve
    /// size), modulus size for FFDHE groups, `None` for post-quantum and
    /// explicit/unknown groups.
    pub size_bits: Option<u16>,
    /// IANA "Recommended" value as of 2026-12-19.
    pub iana: IanaRecommendation,
}

use GroupFamily as F;
use IanaRecommendation as R;

const fn g(code: u16, name: &'static str, family: GroupFamily, size_bits: Option<u16>, iana: IanaRecommendation) -> NamedGroupInfo {
    NamedGroupInfo {
        code,
        name,
        family,
        size_bits,
        iana,
    }
}

const D: R = R::Discouraged;
const N: R = R::NotRecommended;
const Y: R = R::Recommended;

/// Classified subset of the registry, sorted by code point.
static GROUPS: &[NamedGroupInfo] = &[
    g(1, "sect163k1", F::EcBinary, Some(163), D),
    g(2, "sect163r1", F::EcBinary, Some(163), D),
    g(3, "sect163r2", F::EcBinary, Some(163), D),
    g(4, "sect193r1", F::EcBinary, Some(193), D),
    g(5, "sect193r2", F::EcBinary, Some(193), D),
    g(6, "sect233k1", F::EcBinary, Some(233), D),
    g(7, "sect233r1", F::EcBinary, Some(233), D),
    g(8, "sect239k1", F::EcBinary, Some(239), D),
    g(9, "sect283k1", F::EcBinary, Some(283), N),
    g(10, "sect283r1", F::EcBinary, Some(283), N),
    g(11, "sect409k1", F::EcBinary, Some(409), N),
    g(12, "sect409r1", F::EcBinary, Some(409), N),
    g(13, "sect571k1", F::EcBinary, Some(571), N),
    g(14, "sect571r1", F::EcBinary, Some(571), N),
    g(15, "secp160k1", F::EcPrime, Some(160), D),
    g(16, "secp160r1", F::EcPrime, Some(160), D),
    g(17, "secp160r2", F::EcPrime, Some(160), D),
    g(18, "secp192k1", F::EcPrime, Some(192), D),
    g(19, "secp192r1", F::EcPrime, Some(192), D),
    g(20, "secp224k1", F::EcPrime, Some(224), D),
    g(21, "secp224r1", F::EcPrime, Some(224), D),
    g(22, "secp256k1", F::EcPrime, Some(256), N),
    g(23, "secp256r1", F::EcPrime, Some(256), Y),
    g(24, "secp384r1", F::EcPrime, Some(384), Y),
    g(25, "secp521r1", F::EcPrime, Some(521), N),
    g(26, "brainpoolP256r1", F::Brainpool, Some(256), N),
    g(27, "brainpoolP384r1", F::Brainpool, Some(384), N),
    g(28, "brainpoolP512r1", F::Brainpool, Some(512), N),
    g(29, "x25519", F::Montgomery, Some(256), Y),
    g(30, "x448", F::Montgomery, Some(448), Y),
    g(31, "brainpoolP256r1tls13", F::Brainpool, Some(256), N),
    g(32, "brainpoolP384r1tls13", F::Brainpool, Some(384), N),
    g(33, "brainpoolP512r1tls13", F::Brainpool, Some(512), N),
    g(256, "ffdhe2048", F::Ffdhe, Some(2048), N),
    g(257, "ffdhe3072", F::Ffdhe, Some(3072), N),
    g(258, "ffdhe4096", F::Ffdhe, Some(4096), N),
    g(259, "ffdhe6144", F::Ffdhe, Some(6144), N),
    g(260, "ffdhe8192", F::Ffdhe, Some(8192), N),
    g(512, "MLKEM512", F::MlKem, None, N),
    g(513, "MLKEM768", F::MlKem, None, N),
    g(514, "MLKEM1024", F::MlKem, None, N),
    g(4587, "SecP256r1MLKEM768", F::HybridMlKem, None, N),
    g(4588, "X25519MLKEM768", F::HybridMlKem, None, Y),
    g(4589, "SecP384r1MLKEM1024", F::HybridMlKem, None, N),
    g(65281, "arbitrary_explicit_prime_curves", F::ExplicitCurves, None, N),
    g(65282, "arbitrary_explicit_char2_curves", F::ExplicitCurves, None, N),
];

/// Classifies a named group code point.
#[must_use]
pub fn classify_named_group(code: u16) -> NamedGroupInfo {
    match GROUPS.binary_search_by_key(&code, |e| e.code) {
        Ok(i) => match GROUPS.get(i) {
            Some(info) => *info,
            None => g(code, "UNKNOWN", F::Unknown, None, R::Unknown),
        },
        Err(_) => g(code, "UNKNOWN", F::Unknown, None, R::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted() {
        for pair in GROUPS.windows(2) {
            assert!(pair[0].code < pair[1].code);
        }
    }

    #[test]
    fn known_and_unknown() {
        assert_eq!(classify_named_group(29).name, "x25519");
        assert_eq!(classify_named_group(0x11EC).name, "X25519MLKEM768");
        assert_eq!(classify_named_group(19).size_bits, Some(192));
        assert_eq!(classify_named_group(0x0100).family, GroupFamily::Ffdhe);
        let u = classify_named_group(0x7777);
        assert_eq!(u.family, GroupFamily::Unknown);
        assert_eq!(u.iana, IanaRecommendation::Unknown);
        assert_eq!(classify_named_group(0).family, GroupFamily::Unknown);
    }
}
