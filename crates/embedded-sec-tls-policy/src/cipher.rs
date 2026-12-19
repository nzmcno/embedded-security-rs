//! Typed classification of well-known TLS cipher suite code points.
//!
//! Code points, names and the "Recommended" column were checked on
//! 2026-12-19 against the IANA "TLS Cipher Suites" registry
//! (<https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv>).
//! Only the subset below is classified; every other value maps to
//! [`KeyExchange::Unknown`]. Component decomposition (key exchange, cipher,
//! MAC) follows the suite names as defined in RFC 5246 Appendix A.5,
//! RFC 4492/8422, RFC 5288, RFC 5289, RFC 4279, RFC 5487, RFC 6655, RFC 7251,
//! RFC 7905 and RFC 8446 §B.4.

/// Key exchange / authentication family of a suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyExchange {
    /// `TLS_NULL_WITH_NULL_NULL`: no key exchange.
    Null,
    /// Static RSA key transport (no forward secrecy).
    Rsa,
    /// Ephemeral finite-field Diffie-Hellman (DHE_RSA / DHE_DSS).
    Dhe,
    /// Ephemeral elliptic-curve Diffie-Hellman (ECDHE_RSA / ECDHE_ECDSA).
    Ecdhe,
    /// Static ECDH (no forward secrecy).
    EcdhStatic,
    /// Anonymous (DH_anon / ECDH_anon): no server authentication.
    Anonymous,
    /// Pre-shared key only (no forward secrecy).
    Psk,
    /// TLS 1.3 suite: key exchange negotiated separately (RFC 8446 §4.2.7/8).
    Tls13,
    /// Signalling value, not a real suite (`TLS_EMPTY_RENEGOTIATION_INFO_SCSV`,
    /// `TLS_FALLBACK_SCSV`).
    Signaling,
    /// Code point not in this crate's table.
    Unknown,
}

/// Bulk encryption algorithm of a suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BulkCipher {
    /// No encryption.
    Null,
    /// RC4 stream cipher (prohibited by RFC 7465).
    Rc4,
    /// RC2 in CBC mode (export-grade only in TLS).
    Rc2,
    /// Single DES (including DES40).
    Des,
    /// Triple DES (64-bit block).
    TripleDes,
    /// IDEA in CBC mode (64-bit block).
    Idea,
    /// AES in CBC mode.
    AesCbc,
    /// AES-GCM (AEAD).
    AesGcm,
    /// AES-CCM with 16-octet tag (AEAD).
    AesCcm,
    /// AES-CCM with 8-octet tag (AEAD).
    AesCcm8,
    /// ChaCha20-Poly1305 (AEAD).
    ChaCha20Poly1305,
    /// Not classified.
    Unknown,
}

impl BulkCipher {
    /// `true` for AEAD constructions.
    #[must_use]
    pub const fn is_aead(self) -> bool {
        matches!(
            self,
            Self::AesGcm | Self::AesCcm | Self::AesCcm8 | Self::ChaCha20Poly1305
        )
    }
}

/// Record MAC algorithm (`Aead` when the cipher provides integrity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacAlgorithm {
    /// No MAC.
    Null,
    /// HMAC-MD5.
    Md5,
    /// HMAC-SHA1.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA384.
    Sha384,
    /// Integrity provided by the AEAD cipher.
    Aead,
    /// Not classified.
    Unknown,
}

/// Value of the IANA registry's "Recommended" column (RFC 8447 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IanaRecommendation {
    /// `Y`.
    Recommended,
    /// `N`.
    NotRecommended,
    /// `D` (discouraged).
    Discouraged,
    /// Not in this crate's table.
    Unknown,
}

/// Classification of one cipher suite code point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CipherSuiteInfo {
    /// IANA code point.
    pub code: u16,
    /// IANA description, or `"UNKNOWN"`.
    pub name: &'static str,
    /// Key exchange family.
    pub key_exchange: KeyExchange,
    /// Bulk cipher.
    pub cipher: BulkCipher,
    /// MAC algorithm.
    pub mac: MacAlgorithm,
    /// Export-grade (intentionally weakened) suite.
    pub export: bool,
    /// IANA "Recommended" value as of 2026-12-19.
    pub iana: IanaRecommendation,
}

impl CipherSuiteInfo {
    /// `true` if the key exchange provides forward secrecy (DHE, ECDHE,
    /// TLS 1.3). Anonymous suites are excluded because they are
    /// unauthenticated.
    #[must_use]
    pub const fn has_forward_secrecy(&self) -> bool {
        matches!(
            self.key_exchange,
            KeyExchange::Dhe | KeyExchange::Ecdhe | KeyExchange::Tls13
        )
    }
}

use BulkCipher as C;
use IanaRecommendation as R;
use KeyExchange as K;
use MacAlgorithm as M;

const fn s(
    code: u16,
    name: &'static str,
    key_exchange: KeyExchange,
    cipher: BulkCipher,
    mac: MacAlgorithm,
    export: bool,
    iana: IanaRecommendation,
) -> CipherSuiteInfo {
    CipherSuiteInfo {
        code,
        name,
        key_exchange,
        cipher,
        mac,
        export,
        iana,
    }
}

const D: R = R::Discouraged;
const N: R = R::NotRecommended;
const Y: R = R::Recommended;

/// Classified subset of the IANA registry, sorted by code point.
static SUITES: &[CipherSuiteInfo] = &[
    s(0x0000, "TLS_NULL_WITH_NULL_NULL", K::Null, C::Null, M::Null, false, N),
    s(0x0001, "TLS_RSA_WITH_NULL_MD5", K::Rsa, C::Null, M::Md5, false, D),
    s(0x0002, "TLS_RSA_WITH_NULL_SHA", K::Rsa, C::Null, M::Sha1, false, D),
    s(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", K::Rsa, C::Rc4, M::Md5, true, D),
    s(0x0004, "TLS_RSA_WITH_RC4_128_MD5", K::Rsa, C::Rc4, M::Md5, false, D),
    s(0x0005, "TLS_RSA_WITH_RC4_128_SHA", K::Rsa, C::Rc4, M::Sha1, false, D),
    s(0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", K::Rsa, C::Rc2, M::Md5, true, D),
    s(0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA", K::Rsa, C::Idea, M::Sha1, false, D),
    s(0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", K::Rsa, C::Des, M::Sha1, true, D),
    s(0x0009, "TLS_RSA_WITH_DES_CBC_SHA", K::Rsa, C::Des, M::Sha1, false, D),
    s(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", K::Rsa, C::TripleDes, M::Sha1, false, D),
    s(0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", K::Dhe, C::Des, M::Sha1, true, D),
    s(0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA", K::Dhe, C::Des, M::Sha1, false, D),
    s(0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", K::Dhe, C::TripleDes, M::Sha1, false, D),
    s(0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", K::Dhe, C::Des, M::Sha1, true, D),
    s(0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", K::Dhe, C::Des, M::Sha1, false, D),
    s(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", K::Dhe, C::TripleDes, M::Sha1, false, D),
    s(0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", K::Anonymous, C::Rc4, M::Md5, true, D),
    s(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", K::Anonymous, C::Rc4, M::Md5, false, D),
    s(0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", K::Anonymous, C::Des, M::Sha1, true, D),
    s(0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA", K::Anonymous, C::Des, M::Sha1, false, D),
    s(0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", K::Anonymous, C::TripleDes, M::Sha1, false, D),
    s(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", K::Rsa, C::AesCbc, M::Sha1, false, D),
    s(0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", K::Dhe, C::AesCbc, M::Sha1, false, D),
    s(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", K::Dhe, C::AesCbc, M::Sha1, false, D),
    s(0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", K::Anonymous, C::AesCbc, M::Sha1, false, D),
    s(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", K::Rsa, C::AesCbc, M::Sha1, false, D),
    s(0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", K::Dhe, C::AesCbc, M::Sha1, false, D),
    s(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", K::Dhe, C::AesCbc, M::Sha1, false, D),
    s(0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA", K::Anonymous, C::AesCbc, M::Sha1, false, D),
    s(0x003B, "TLS_RSA_WITH_NULL_SHA256", K::Rsa, C::Null, M::Sha256, false, D),
    s(0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", K::Rsa, C::AesCbc, M::Sha256, false, D),
    s(0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", K::Rsa, C::AesCbc, M::Sha256, false, D),
    s(0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", K::Dhe, C::AesCbc, M::Sha256, false, D),
    s(0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", K::Dhe, C::AesCbc, M::Sha256, false, D),
    s(0x008C, "TLS_PSK_WITH_AES_128_CBC_SHA", K::Psk, C::AesCbc, M::Sha1, false, N),
    s(0x008D, "TLS_PSK_WITH_AES_256_CBC_SHA", K::Psk, C::AesCbc, M::Sha1, false, N),
    s(0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", K::Rsa, C::AesGcm, M::Aead, false, D),
    s(0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", K::Rsa, C::AesGcm, M::Aead, false, D),
    s(0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", K::Dhe, C::AesGcm, M::Aead, false, D),
    s(0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", K::Dhe, C::AesGcm, M::Aead, false, D),
    s(0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", K::Anonymous, C::AesGcm, M::Aead, false, D),
    s(0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384", K::Anonymous, C::AesGcm, M::Aead, false, D),
    s(0x00A8, "TLS_PSK_WITH_AES_128_GCM_SHA256", K::Psk, C::AesGcm, M::Aead, false, N),
    s(0x00A9, "TLS_PSK_WITH_AES_256_GCM_SHA384", K::Psk, C::AesGcm, M::Aead, false, N),
    s(0x00FF, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", K::Signaling, C::Null, M::Null, false, N),
    s(0x1301, "TLS_AES_128_GCM_SHA256", K::Tls13, C::AesGcm, M::Aead, false, Y),
    s(0x1302, "TLS_AES_256_GCM_SHA384", K::Tls13, C::AesGcm, M::Aead, false, Y),
    s(0x1303, "TLS_CHACHA20_POLY1305_SHA256", K::Tls13, C::ChaCha20Poly1305, M::Aead, false, Y),
    s(0x1304, "TLS_AES_128_CCM_SHA256", K::Tls13, C::AesCcm, M::Aead, false, Y),
    s(0x1305, "TLS_AES_128_CCM_8_SHA256", K::Tls13, C::AesCcm8, M::Aead, false, N),
    s(0x5600, "TLS_FALLBACK_SCSV", K::Signaling, C::Null, M::Null, false, N),
    s(0xC001, "TLS_ECDH_ECDSA_WITH_NULL_SHA", K::EcdhStatic, C::Null, M::Sha1, false, D),
    s(0xC002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", K::EcdhStatic, C::Rc4, M::Sha1, false, D),
    s(0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", K::Ecdhe, C::Null, M::Sha1, false, D),
    s(0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", K::Ecdhe, C::Rc4, M::Sha1, false, D),
    s(0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", K::Ecdhe, C::TripleDes, M::Sha1, false, N),
    s(0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", K::Ecdhe, C::AesCbc, M::Sha1, false, N),
    s(0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", K::Ecdhe, C::AesCbc, M::Sha1, false, N),
    s(0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA", K::Ecdhe, C::Null, M::Sha1, false, D),
    s(0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", K::Ecdhe, C::Rc4, M::Sha1, false, D),
    s(0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", K::Ecdhe, C::TripleDes, M::Sha1, false, N),
    s(0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", K::Ecdhe, C::AesCbc, M::Sha1, false, N),
    s(0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", K::Ecdhe, C::AesCbc, M::Sha1, false, N),
    s(0xC015, "TLS_ECDH_anon_WITH_NULL_SHA", K::Anonymous, C::Null, M::Sha1, false, D),
    s(0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA", K::Anonymous, C::Rc4, M::Sha1, false, D),
    s(0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", K::Anonymous, C::TripleDes, M::Sha1, false, D),
    s(0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", K::Anonymous, C::AesCbc, M::Sha1, false, D),
    s(0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", K::Anonymous, C::AesCbc, M::Sha1, false, D),
    s(0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", K::Ecdhe, C::AesCbc, M::Sha256, false, N),
    s(0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", K::Ecdhe, C::AesCbc, M::Sha384, false, N),
    s(0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", K::Ecdhe, C::AesCbc, M::Sha256, false, N),
    s(0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", K::Ecdhe, C::AesCbc, M::Sha384, false, N),
    s(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", K::Ecdhe, C::AesGcm, M::Aead, false, Y),
    s(0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", K::Ecdhe, C::AesGcm, M::Aead, false, Y),
    s(0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", K::Ecdhe, C::AesGcm, M::Aead, false, Y),
    s(0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", K::Ecdhe, C::AesGcm, M::Aead, false, Y),
    s(0xC09C, "TLS_RSA_WITH_AES_128_CCM", K::Rsa, C::AesCcm, M::Aead, false, D),
    s(0xC09D, "TLS_RSA_WITH_AES_256_CCM", K::Rsa, C::AesCcm, M::Aead, false, D),
    s(0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", K::Ecdhe, C::AesCcm, M::Aead, false, N),
    s(0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", K::Ecdhe, C::AesCcm, M::Aead, false, N),
    s(0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", K::Ecdhe, C::AesCcm8, M::Aead, false, N),
    s(0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", K::Ecdhe, C::AesCcm8, M::Aead, false, N),
    s(0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", K::Ecdhe, C::ChaCha20Poly1305, M::Aead, false, Y),
    s(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", K::Ecdhe, C::ChaCha20Poly1305, M::Aead, false, Y),
    s(0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", K::Dhe, C::ChaCha20Poly1305, M::Aead, false, D),
];

/// Classifies a cipher suite code point. Codes outside the table return an
/// entry with [`KeyExchange::Unknown`], [`BulkCipher::Unknown`],
/// [`MacAlgorithm::Unknown`] and name `"UNKNOWN"`.
#[must_use]
pub fn classify_cipher_suite(code: u16) -> CipherSuiteInfo {
    // Table is sorted by code, so a binary search is exact.
    match SUITES.binary_search_by_key(&code, |e| e.code) {
        Ok(i) => match SUITES.get(i) {
            Some(info) => *info,
            None => unknown(code),
        },
        Err(_) => unknown(code),
    }
}

const fn unknown(code: u16) -> CipherSuiteInfo {
    s(code, "UNKNOWN", K::Unknown, C::Unknown, M::Unknown, false, R::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        for pair in SUITES.windows(2) {
            assert!(pair[0].code < pair[1].code, "{:#06x} !< {:#06x}", pair[0].code, pair[1].code);
        }
    }

    #[test]
    fn table_names_are_consistent_with_components() {
        for e in SUITES {
            if e.export {
                assert!(e.name.contains("EXPORT"), "{}", e.name);
            }
            if e.cipher == BulkCipher::Rc4 {
                assert!(e.name.contains("RC4"), "{}", e.name);
            }
            if e.cipher == BulkCipher::TripleDes {
                assert!(e.name.contains("3DES"), "{}", e.name);
            }
            if e.key_exchange == KeyExchange::Anonymous {
                assert!(e.name.contains("_anon_"), "{}", e.name);
            }
            if e.cipher.is_aead() {
                assert_eq!(e.mac, MacAlgorithm::Aead, "{}", e.name);
            }
            if e.key_exchange == KeyExchange::Tls13 {
                assert_eq!(e.code >> 8, 0x13, "{}", e.name);
            }
        }
    }

    #[test]
    fn known_codes() {
        let rc4 = classify_cipher_suite(0x0005);
        assert_eq!(rc4.name, "TLS_RSA_WITH_RC4_128_SHA");
        assert_eq!(rc4.cipher, BulkCipher::Rc4);
        assert_eq!(rc4.key_exchange, KeyExchange::Rsa);
        assert!(!rc4.has_forward_secrecy());

        let gcm = classify_cipher_suite(0xC02F);
        assert!(gcm.has_forward_secrecy());
        assert!(gcm.cipher.is_aead());
        assert_eq!(gcm.iana, IanaRecommendation::Recommended);

        assert_eq!(classify_cipher_suite(0x1301).key_exchange, KeyExchange::Tls13);
        assert_eq!(classify_cipher_suite(0x5600).key_exchange, KeyExchange::Signaling);
    }

    #[test]
    fn unknown_codes() {
        for code in [0x0010u16, 0x00FE, 0x1306, 0xFFFF, 0xC031] {
            let info = classify_cipher_suite(code);
            assert_eq!(info.code, code);
            assert_eq!(info.key_exchange, KeyExchange::Unknown);
            assert_eq!(info.name, "UNKNOWN");
        }
    }
}
