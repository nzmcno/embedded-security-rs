//! Object identifiers recognised by this crate and their classification.
//!
//! Every constant is the DER *content* octets of the OBJECT IDENTIFIER (no tag
//! or length), derived by hand with X.690 §8.19: the first two arcs are
//! combined as `40 * a + b`, every arc is written base-128, big-endian, with
//! the high bit set on all but the last octet. Example: `840` =
//! `6 * 128 + 72` → `0x86 0x48`; `113549` = `6 * 128² + 119 * 128 + 13` →
//! `0x86 0xF7 0x0D`; `10045` = `78 * 128 + 61` → `0xCE 0x3D`;
//! `132` = `1 * 128 + 4` → `0x81 0x04`.
//!
//! Arc values come from RFC 3279, RFC 4055, RFC 5480, RFC 5758, RFC 8410 and
//! RFC 5280 §4.2.1 (cited, not copied).

/// 1.2.840.113549.1.1.1 rsaEncryption (RFC 3279 §2.3.1).
pub(crate) const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// 1.2.840.113549.1.1.2 md2WithRSAEncryption (RFC 3279 §2.2.1).
pub(crate) const MD2_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x02];
/// 1.2.840.113549.1.1.4 md5WithRSAEncryption (RFC 3279 §2.2.1).
pub(crate) const MD5_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
/// 1.2.840.113549.1.1.5 sha1WithRSAEncryption (RFC 3279 §2.2.1).
pub(crate) const SHA1_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
/// 1.2.840.113549.1.1.10 id-RSASSA-PSS (RFC 4055 §3.1).
pub(crate) const RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
/// 1.2.840.113549.1.1.11 sha256WithRSAEncryption (RFC 4055 §5).
pub(crate) const SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// 1.2.840.113549.1.1.12 sha384WithRSAEncryption (RFC 4055 §5).
pub(crate) const SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
/// 1.2.840.113549.1.1.13 sha512WithRSAEncryption (RFC 4055 §5).
pub(crate) const SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
/// 1.2.840.10040.4.3 id-dsa-with-sha1 (RFC 3279 §2.2.2). `10040` = `78 * 128 + 56`.
pub(crate) const DSA_WITH_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x03];
/// 1.2.840.10045.4.1 ecdsa-with-SHA1 (RFC 3279 §2.2.3).
pub(crate) const ECDSA_WITH_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
/// 1.2.840.10045.4.3.2 ecdsa-with-SHA256 (RFC 5758 §3.2).
pub(crate) const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// 1.2.840.10045.4.3.3 ecdsa-with-SHA384 (RFC 5758 §3.2).
pub(crate) const ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
/// 1.2.840.10045.4.3.4 ecdsa-with-SHA512 (RFC 5758 §3.2).
pub(crate) const ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
/// 1.2.840.10045.2.1 id-ecPublicKey (RFC 5480 §2.1.1).
pub(crate) const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// 1.3.101.112 id-Ed25519 (RFC 8410 §3).
pub(crate) const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// 1.3.101.113 id-Ed448 (RFC 8410 §3).
pub(crate) const ED448: &[u8] = &[0x2B, 0x65, 0x71];

/// 1.2.840.10045.3.1.7 secp256r1 / P-256 (RFC 5480 §2.1.1.1).
pub(crate) const CURVE_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// 1.3.132.0.34 secp384r1 / P-384 (RFC 5480 §2.1.1.1).
pub(crate) const CURVE_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
/// 1.3.132.0.35 secp521r1 / P-521 (RFC 5480 §2.1.1.1).
pub(crate) const CURVE_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
/// 1.3.132.0.10 secp256k1 (SEC 2 §A.2.1).
pub(crate) const CURVE_SECP256K1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x0A];

/// 2.5.4.3 id-at-commonName (RFC 5280 Appendix A.1). `2 * 40 + 5 = 0x55`.
pub(crate) const AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// 2.5.29.15 id-ce-keyUsage (RFC 5280 §4.2.1.3).
pub(crate) const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// 2.5.29.17 id-ce-subjectAltName (RFC 5280 §4.2.1.6).
pub(crate) const EXT_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// 2.5.29.19 id-ce-basicConstraints (RFC 5280 §4.2.1.9).
pub(crate) const EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// 2.5.29.37 id-ce-extKeyUsage (RFC 5280 §4.2.1.12).
pub(crate) const EXT_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];

/// 2.5.29.37.0 anyExtendedKeyUsage (RFC 5280 §4.2.1.12).
pub(crate) const EKU_ANY: &[u8] = &[0x55, 0x1D, 0x25, 0x00];
/// 1.3.6.1.5.5.7.3.1 id-kp-serverAuth (RFC 5280 §4.2.1.12).
pub(crate) const EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// 1.3.6.1.5.5.7.3.2 id-kp-clientAuth.
pub(crate) const EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// 1.3.6.1.5.5.7.3.3 id-kp-codeSigning.
pub(crate) const EKU_CODE_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
/// 1.3.6.1.5.5.7.3.4 id-kp-emailProtection.
pub(crate) const EKU_EMAIL_PROTECTION: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04];
/// 1.3.6.1.5.5.7.3.8 id-kp-timeStamping.
pub(crate) const EKU_TIME_STAMPING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
/// 1.3.6.1.5.5.7.3.9 id-kp-OCSPSigning.
pub(crate) const EKU_OCSP_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];

/// Certificate signature algorithm, classified from its OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// md2WithRSAEncryption (obsolete).
    Md2WithRsa,
    /// md5WithRSAEncryption (obsolete).
    Md5WithRsa,
    /// sha1WithRSAEncryption.
    Sha1WithRsa,
    /// sha256WithRSAEncryption.
    Sha256WithRsa,
    /// sha384WithRSAEncryption.
    Sha384WithRsa,
    /// sha512WithRSAEncryption.
    Sha512WithRsa,
    /// RSASSA-PSS (hash is in the parameters, which are not decoded).
    RsaPss,
    /// id-dsa-with-sha1.
    DsaWithSha1,
    /// ecdsa-with-SHA1.
    EcdsaWithSha1,
    /// ecdsa-with-SHA256.
    EcdsaWithSha256,
    /// ecdsa-with-SHA384.
    EcdsaWithSha384,
    /// ecdsa-with-SHA512.
    EcdsaWithSha512,
    /// Ed25519 (RFC 8410).
    Ed25519,
    /// Ed448 (RFC 8410).
    Ed448,
    /// Any other OID; the raw OID is kept in the summary.
    Unknown,
}

impl SignatureAlgorithm {
    /// Classifies DER OID content octets.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Self {
        match oid {
            MD2_WITH_RSA => Self::Md2WithRsa,
            MD5_WITH_RSA => Self::Md5WithRsa,
            SHA1_WITH_RSA => Self::Sha1WithRsa,
            SHA256_WITH_RSA => Self::Sha256WithRsa,
            SHA384_WITH_RSA => Self::Sha384WithRsa,
            SHA512_WITH_RSA => Self::Sha512WithRsa,
            RSASSA_PSS => Self::RsaPss,
            DSA_WITH_SHA1 => Self::DsaWithSha1,
            ECDSA_WITH_SHA1 => Self::EcdsaWithSha1,
            ECDSA_WITH_SHA256 => Self::EcdsaWithSha256,
            ECDSA_WITH_SHA384 => Self::EcdsaWithSha384,
            ECDSA_WITH_SHA512 => Self::EcdsaWithSha512,
            ED25519 => Self::Ed25519,
            ED448 => Self::Ed448,
            _ => Self::Unknown,
        }
    }
}

/// Subject public key algorithm, classified from its OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyAlgorithm {
    /// rsaEncryption.
    Rsa,
    /// RSASSA-PSS key (id-RSASSA-PSS used as a key algorithm, RFC 4055 §1.2).
    RsaPss,
    /// id-ecPublicKey.
    Ec,
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
    /// Any other OID.
    Unknown,
}

impl PublicKeyAlgorithm {
    /// Classifies DER OID content octets.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Self {
        match oid {
            RSA_ENCRYPTION => Self::Rsa,
            RSASSA_PSS => Self::RsaPss,
            EC_PUBLIC_KEY => Self::Ec,
            ED25519 => Self::Ed25519,
            ED448 => Self::Ed448,
            _ => Self::Unknown,
        }
    }
}

/// Named elliptic curve from the EC key parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NamedCurve {
    /// secp256r1 / P-256.
    P256,
    /// secp384r1 / P-384.
    P384,
    /// secp521r1 / P-521.
    P521,
    /// secp256k1.
    Secp256k1,
    /// A named curve OID this crate does not recognise.
    Unknown,
}

impl NamedCurve {
    /// Classifies DER OID content octets.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Self {
        match oid {
            CURVE_P256 => Self::P256,
            CURVE_P384 => Self::P384,
            CURVE_P521 => Self::P521,
            CURVE_SECP256K1 => Self::Secp256k1,
            _ => Self::Unknown,
        }
    }

    /// Field size in bits, or `None` for unknown curves.
    #[must_use]
    pub const fn bits(self) -> Option<u32> {
        match self {
            Self::P256 | Self::Secp256k1 => Some(256),
            Self::P384 => Some(384),
            Self::P521 => Some(521),
            Self::Unknown => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_signature_oids() {
        assert_eq!(SignatureAlgorithm::from_oid(SHA256_WITH_RSA), SignatureAlgorithm::Sha256WithRsa);
        assert_eq!(SignatureAlgorithm::from_oid(SHA1_WITH_RSA), SignatureAlgorithm::Sha1WithRsa);
        assert_eq!(SignatureAlgorithm::from_oid(ECDSA_WITH_SHA256), SignatureAlgorithm::EcdsaWithSha256);
        assert_eq!(SignatureAlgorithm::from_oid(ED25519), SignatureAlgorithm::Ed25519);
        assert_eq!(SignatureAlgorithm::from_oid(&[]), SignatureAlgorithm::Unknown);
        assert_eq!(SignatureAlgorithm::from_oid(&[0x2A]), SignatureAlgorithm::Unknown);
    }

    #[test]
    fn classifies_keys_and_curves() {
        assert_eq!(PublicKeyAlgorithm::from_oid(RSA_ENCRYPTION), PublicKeyAlgorithm::Rsa);
        assert_eq!(PublicKeyAlgorithm::from_oid(EC_PUBLIC_KEY), PublicKeyAlgorithm::Ec);
        assert_eq!(PublicKeyAlgorithm::from_oid(ED448), PublicKeyAlgorithm::Ed448);
        assert_eq!(NamedCurve::from_oid(CURVE_P384), NamedCurve::P384);
        assert_eq!(NamedCurve::from_oid(CURVE_P384).bits(), Some(384));
        assert_eq!(NamedCurve::from_oid(CURVE_P521).bits(), Some(521));
        assert_eq!(NamedCurve::from_oid(&[0x01]).bits(), None);
    }

    #[test]
    fn hand_derived_encodings() {
        // 1.2.840.113549 → 0x2A, 0x86 0x48, 0x86 0xF7 0x0D (see module docs).
        assert_eq!(&RSA_ENCRYPTION[..6], &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]);
        // 1.3.132.0.34: 1*40+3 = 43 = 0x2B; 132 → 0x81 0x04; 0; 34 = 0x22.
        assert_eq!(CURVE_P384, &[0x2B, 0x81, 0x04, 0x00, 0x22]);
    }
}
