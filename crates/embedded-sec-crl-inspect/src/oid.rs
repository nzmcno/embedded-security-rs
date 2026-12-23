//! Object identifiers recognised by this crate.
//!
//! Every constant is the DER *content* octets of the OBJECT IDENTIFIER (no tag
//! or length), derived by hand with X.690 §8.19: the first two arcs are
//! combined as `40 * a + b`, every arc is written base-128, big-endian, with
//! the high bit set on all but the last octet. Examples: `2.5` → `2*40+5 =
//! 0x55`; `29` → `0x1D`; `840` = `6 * 128 + 72` → `0x86 0x48`; `113549` =
//! `6 * 128² + 119 * 128 + 13` → `0x86 0xF7 0x0D`; `10045` = `78 * 128 + 61`
//! → `0xCE 0x3D`.
//!
//! Arc values come from RFC 3279, RFC 4055, RFC 5758, RFC 8410 and RFC 5280
//! §4.2.1, §5.2, §5.3 (cited, not copied).

use core::fmt;

// --- signature algorithms -------------------------------------------------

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
/// 1.3.101.112 id-Ed25519 (RFC 8410 §3).
pub(crate) const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// 1.3.101.113 id-Ed448 (RFC 8410 §3).
pub(crate) const ED448: &[u8] = &[0x2B, 0x65, 0x71];

// --- CRL extensions (RFC 5280 §5.2) ----------------------------------------

/// 2.5.29.35 id-ce-authorityKeyIdentifier (§5.2.1). `35` = `0x23`.
pub(crate) const EXT_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x23];
/// 2.5.29.18 id-ce-issuerAltName (§5.2.2). `18` = `0x12`.
pub(crate) const EXT_ISSUER_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x12];
/// 2.5.29.20 id-ce-cRLNumber (§5.2.3). `20` = `0x14`.
pub(crate) const EXT_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
/// 2.5.29.27 id-ce-deltaCRLIndicator (§5.2.4). `27` = `0x1B`.
pub(crate) const EXT_DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1D, 0x1B];
/// 2.5.29.28 id-ce-issuingDistributionPoint (§5.2.5). `28` = `0x1C`.
pub(crate) const EXT_ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1D, 0x1C];
/// 2.5.29.46 id-ce-freshestCRL (§5.2.6). `46` = `0x2E`.
pub(crate) const EXT_FRESHEST_CRL: &[u8] = &[0x55, 0x1D, 0x2E];
/// 1.3.6.1.5.5.7.1.1 id-pe-authorityInfoAccess (§5.2.7). `1*40+3 = 0x2B`.
pub(crate) const EXT_AUTHORITY_INFO_ACCESS: &[u8] =
    &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

// --- CRL entry extensions (RFC 5280 §5.3) ----------------------------------

/// 2.5.29.21 id-ce-cRLReasons (§5.3.1). `21` = `0x15`.
pub(crate) const EXT_REASON_CODE: &[u8] = &[0x55, 0x1D, 0x15];
/// 2.5.29.24 id-ce-invalidityDate (§5.3.2). `24` = `0x18`.
pub(crate) const EXT_INVALIDITY_DATE: &[u8] = &[0x55, 0x1D, 0x18];
/// 2.5.29.29 id-ce-certificateIssuer (§5.3.3). `29` = `0x1D`.
pub(crate) const EXT_CERTIFICATE_ISSUER: &[u8] = &[0x55, 0x1D, 0x1D];

/// CRL signature algorithm, classified from its OID.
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
    /// Any other OID; use [`crate::Crl::signature_algorithm_oid`].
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

    /// `true` for algorithms built on MD2, MD5 or SHA-1, whose collision
    /// resistance is broken (RFC 6151 for MD5; SHA-1 deprecated for
    /// signatures, e.g. RFC 9155 in the TLS context).
    ///
    /// `false` for [`RsaPss`](Self::RsaPss) and [`Unknown`](Self::Unknown),
    /// although their hash is not known.
    #[must_use]
    pub const fn uses_weak_hash(self) -> bool {
        matches!(
            self,
            Self::Md2WithRsa
                | Self::Md5WithRsa
                | Self::Sha1WithRsa
                | Self::DsaWithSha1
                | Self::EcdsaWithSha1
        )
    }
}

/// DER content octets of an OBJECT IDENTIFIER (no tag or length).
///
/// `Display` and `Debug` render the dotted-decimal form (`2.5.29.20`).
/// Malformed content is rendered as `#` followed by lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid<'a>(pub(crate) &'a [u8]);

impl<'a> Oid<'a> {
    /// The content octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Display for Oid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_dotted(f, self.0)
    }
}

impl fmt::Debug for Oid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Oid(")?;
        write_dotted(f, self.0)?;
        f.write_str(")")
    }
}

/// Writes OID content octets in dotted-decimal form (`2.5.4.3`).
///
/// Malformed content (empty, an arc that does not terminate, or an arc longer
/// than nine octets) is written as `#` followed by lowercase hex of the content.
fn write_dotted(f: &mut fmt::Formatter<'_>, oid: &[u8]) -> fmt::Result {
    if !is_well_formed(oid) {
        f.write_str("#")?;
        for b in oid {
            write!(f, "{b:02x}")?;
        }
        return Ok(());
    }
    let mut first = true;
    let mut arc: u64 = 0;
    for &b in oid {
        // is_well_formed guarantees no overflow here.
        arc = (arc << 7) | u64::from(b & 0x7F);
        if b & 0x80 != 0 {
            continue;
        }
        if first {
            // X.690 §8.19.4: the first subidentifier encodes 40 * a + b.
            let (a, rest) = if arc < 40 {
                (0, arc)
            } else if arc < 80 {
                (1, arc - 40)
            } else {
                (2, arc - 80)
            };
            write!(f, "{a}.{rest}")?;
            first = false;
        } else {
            write!(f, ".{arc}")?;
        }
        arc = 0;
    }
    Ok(())
}

/// `true` if every arc terminates and has at most nine octets (63 bits).
fn is_well_formed(oid: &[u8]) -> bool {
    if oid.is_empty() || oid.last().is_some_and(|b| b & 0x80 != 0) {
        return false;
    }
    let mut arc_bits: u32 = 0;
    for &b in oid {
        arc_bits = arc_bits.saturating_add(7);
        if arc_bits > 63 {
            return false;
        }
        if b & 0x80 == 0 {
            arc_bits = 0;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;

    fn dotted(oid: &[u8]) -> String {
        format!("{}", Oid(oid))
    }

    #[test]
    fn classifies_known_signature_oids() {
        use SignatureAlgorithm as Alg;
        assert_eq!(Alg::from_oid(MD2_WITH_RSA), Alg::Md2WithRsa);
        assert_eq!(Alg::from_oid(MD5_WITH_RSA), Alg::Md5WithRsa);
        assert_eq!(Alg::from_oid(SHA1_WITH_RSA), Alg::Sha1WithRsa);
        assert_eq!(Alg::from_oid(SHA256_WITH_RSA), Alg::Sha256WithRsa);
        assert_eq!(Alg::from_oid(ECDSA_WITH_SHA256), Alg::EcdsaWithSha256);
        assert_eq!(Alg::from_oid(ED25519), Alg::Ed25519);
        assert_eq!(Alg::from_oid(&[]), Alg::Unknown);
        assert_eq!(Alg::from_oid(&[0x2A]), Alg::Unknown);
    }

    #[test]
    fn weak_hash_classification() {
        assert!(SignatureAlgorithm::Md5WithRsa.uses_weak_hash());
        assert!(SignatureAlgorithm::EcdsaWithSha1.uses_weak_hash());
        assert!(!SignatureAlgorithm::Sha256WithRsa.uses_weak_hash());
        assert!(!SignatureAlgorithm::Unknown.uses_weak_hash());
    }

    /// Rendering every table entry back to dotted form cross-checks the
    /// hand-derived octets against the arcs written in their doc comments.
    #[test]
    fn constants_render_to_their_documented_arcs() {
        let table: [(&[u8], &str); 24] = [
            (MD2_WITH_RSA, "1.2.840.113549.1.1.2"),
            (MD5_WITH_RSA, "1.2.840.113549.1.1.4"),
            (SHA1_WITH_RSA, "1.2.840.113549.1.1.5"),
            (RSASSA_PSS, "1.2.840.113549.1.1.10"),
            (SHA256_WITH_RSA, "1.2.840.113549.1.1.11"),
            (SHA384_WITH_RSA, "1.2.840.113549.1.1.12"),
            (SHA512_WITH_RSA, "1.2.840.113549.1.1.13"),
            (DSA_WITH_SHA1, "1.2.840.10040.4.3"),
            (ECDSA_WITH_SHA1, "1.2.840.10045.4.1"),
            (ECDSA_WITH_SHA256, "1.2.840.10045.4.3.2"),
            (ECDSA_WITH_SHA384, "1.2.840.10045.4.3.3"),
            (ECDSA_WITH_SHA512, "1.2.840.10045.4.3.4"),
            (ED25519, "1.3.101.112"),
            (ED448, "1.3.101.113"),
            (EXT_AUTHORITY_KEY_IDENTIFIER, "2.5.29.35"),
            (EXT_ISSUER_ALT_NAME, "2.5.29.18"),
            (EXT_CRL_NUMBER, "2.5.29.20"),
            (EXT_DELTA_CRL_INDICATOR, "2.5.29.27"),
            (EXT_ISSUING_DISTRIBUTION_POINT, "2.5.29.28"),
            (EXT_FRESHEST_CRL, "2.5.29.46"),
            (EXT_AUTHORITY_INFO_ACCESS, "1.3.6.1.5.5.7.1.1"),
            (EXT_REASON_CODE, "2.5.29.21"),
            (EXT_INVALIDITY_DATE, "2.5.29.24"),
            (EXT_CERTIFICATE_ISSUER, "2.5.29.29"),
        ];
        for (octets, text) in table {
            assert_eq!(dotted(octets), text);
        }
    }

    #[test]
    fn dotted_rendering_edge_cases() {
        // 2.999: 80 + 999 = 1079 = 8*128 + 55 → 0x88 0x37.
        assert_eq!(dotted(&[0x88, 0x37]), "2.999");
        assert_eq!(dotted(&[]), "#");
        assert_eq!(dotted(&[0x55, 0x86]), "#5586");
        // One ten-octet subidentifier: 70 bits, wider than u64.
        let wide = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        assert!(dotted(&wide).starts_with('#'));
        assert_eq!(format!("{:?}", Oid(EXT_REASON_CODE)), "Oid(2.5.29.21)");
    }
}
