//! Fixed-size summary types.

use crate::bounded::BoundedBytes;
use crate::oid::{NamedCurve, PublicKeyAlgorithm, SignatureAlgorithm};

/// Bytes kept from the serial number INTEGER content (RFC 5280 §4.1.2.2 allows
/// up to 20 octets; 32 leaves room for a sign octet and non-conforming CAs).
pub const MAX_SERIAL_LEN: usize = 32;
/// Bytes kept from an OID's content octets.
pub const MAX_OID_LEN: usize = 32;
/// Bytes kept from the raw DER of an issuer or subject `Name`.
pub const MAX_NAME_LEN: usize = 128;
/// Bytes kept from a commonName value (RFC 5280 Appendix A: `ub-common-name` is 64).
pub const MAX_CN_LEN: usize = 64;
/// Number of SAN `dNSName` entries stored (all are counted).
pub const MAX_DNS_NAMES: usize = 8;
/// Bytes kept from each stored `dNSName`.
pub const MAX_DNS_NAME_LEN: usize = 128;
/// Maximum number of extensions processed before [`crate::Error::LimitExceeded`].
pub const MAX_EXTENSIONS: usize = 64;
/// Maximum number of attributes per `Name` before [`crate::Error::LimitExceeded`].
pub const MAX_NAME_ATTRIBUTES: usize = 64;
/// Maximum number of SAN entries before [`crate::Error::LimitExceeded`].
pub const MAX_SAN_ENTRIES: usize = 1024;
/// Maximum number of extended key usage OIDs before [`crate::Error::LimitExceeded`].
pub const MAX_EKU_ENTRIES: usize = 64;

/// Certificate version (RFC 5280 §4.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateVersion {
    /// v1 (encoded value 0, or the version field absent).
    V1,
    /// v2 (encoded value 1).
    V2,
    /// v3 (encoded value 2).
    V3,
    /// Any other encoded value in `3..=255`.
    Other(u8),
}

impl CertificateVersion {
    /// Maps the encoded INTEGER value to a version.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::V1,
            1 => Self::V2,
            2 => Self::V3,
            other => Self::Other(other),
        }
    }
}

/// Summary of an issuer or subject distinguished name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NameSummary {
    /// Raw DER of the `Name` (tag and length included), truncated to
    /// [`MAX_NAME_LEN`].
    pub raw: BoundedBytes<MAX_NAME_LEN>,
    /// Value of the last commonName attribute (in DER order) if it used a
    /// string type this crate copies (UTF8String, PrintableString,
    /// TeletexString, IA5String, VisibleString). Bytes are copied verbatim.
    pub common_name: Option<BoundedBytes<MAX_CN_LEN>>,
    /// Number of AttributeTypeAndValue entries.
    pub attribute_count: u16,
}

/// Validity period in Unix seconds (UTC). Both bounds are inclusive
/// (RFC 5280 §4.1.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Validity {
    /// notBefore.
    pub not_before: i64,
    /// notAfter.
    pub not_after: i64,
}

/// Subject public key information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PublicKeySummary {
    /// Classified algorithm.
    pub algorithm: PublicKeyAlgorithm,
    /// Raw OID content octets of the algorithm.
    pub algorithm_oid: BoundedBytes<MAX_OID_LEN>,
    /// Named curve for EC keys whose parameters are a namedCurve OID.
    pub curve: Option<NamedCurve>,
    /// Key size in bits: RSA modulus bit length; EC curve field size;
    /// 256 for Ed25519 and 448 for Ed448. `None` when not derivable.
    pub key_bits: Option<u32>,
}

/// basicConstraints extension (RFC 5280 §4.2.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BasicConstraints {
    /// cA flag (DEFAULT FALSE).
    pub ca: bool,
    /// pathLenConstraint, if present.
    pub path_len: Option<u32>,
    /// Whether the extension was marked critical.
    pub critical: bool,
}

/// keyUsage extension (RFC 5280 §4.2.1.3). Bit `i` of [`KeyUsage::bits`] is
/// named bit `i` of the ASN.1 definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct KeyUsage {
    /// Named bits 0..=15 as a mask.
    pub bits: u16,
    /// Whether the extension was marked critical.
    pub critical: bool,
}

impl KeyUsage {
    /// digitalSignature (0).
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    /// nonRepudiation / contentCommitment (1).
    pub const CONTENT_COMMITMENT: u16 = 1 << 1;
    /// keyEncipherment (2).
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    /// dataEncipherment (3).
    pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
    /// keyAgreement (4).
    pub const KEY_AGREEMENT: u16 = 1 << 4;
    /// keyCertSign (5).
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    /// cRLSign (6).
    pub const CRL_SIGN: u16 = 1 << 6;
    /// encipherOnly (7).
    pub const ENCIPHER_ONLY: u16 = 1 << 7;
    /// decipherOnly (8).
    pub const DECIPHER_ONLY: u16 = 1 << 8;

    /// Returns `true` if every bit in `flags` is set.
    #[must_use]
    pub const fn contains(&self, flags: u16) -> bool {
        self.bits & flags == flags
    }
}

/// extendedKeyUsage extension (RFC 5280 §4.2.1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct ExtendedKeyUsage {
    /// id-kp-serverAuth present.
    pub server_auth: bool,
    /// id-kp-clientAuth present.
    pub client_auth: bool,
    /// id-kp-codeSigning present.
    pub code_signing: bool,
    /// id-kp-emailProtection present.
    pub email_protection: bool,
    /// id-kp-timeStamping present.
    pub time_stamping: bool,
    /// id-kp-OCSPSigning present.
    pub ocsp_signing: bool,
    /// anyExtendedKeyUsage present.
    pub any: bool,
    /// Number of other purpose OIDs.
    pub other_count: u16,
    /// Whether the extension was marked critical.
    pub critical: bool,
}

/// subjectAltName extension (RFC 5280 §4.2.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SubjectAltNames {
    /// Whether the extension was marked critical.
    pub critical: bool,
    /// Total number of GeneralName entries.
    pub total: u16,
    /// Number of `dNSName` entries (stored or not).
    pub dns_count: u16,
    /// Number of `iPAddress` entries.
    pub ip_count: u16,
    /// Number of `rfc822Name` entries.
    pub email_count: u16,
    /// Number of `uniformResourceIdentifier` entries.
    pub uri_count: u16,
    /// Number of entries of any other GeneralName type.
    pub other_count: u16,
    dns_names: [BoundedBytes<MAX_DNS_NAME_LEN>; MAX_DNS_NAMES],
    stored: usize,
}

impl SubjectAltNames {
    /// Returns an empty SAN summary.
    #[must_use]
    pub const fn new(critical: bool) -> Self {
        Self {
            critical,
            total: 0,
            dns_count: 0,
            ip_count: 0,
            email_count: 0,
            uri_count: 0,
            other_count: 0,
            dns_names: [BoundedBytes::new(); MAX_DNS_NAMES],
            stored: 0,
        }
    }

    /// The first [`MAX_DNS_NAMES`] `dNSName` values, in certificate order.
    /// IA5String bytes are copied verbatim (no case folding).
    #[must_use]
    pub fn dns_names(&self) -> &[BoundedBytes<MAX_DNS_NAME_LEN>] {
        self.dns_names.get(..self.stored).unwrap_or(&[])
    }

    /// Returns `true` if more `dNSName` entries existed than were stored.
    #[must_use]
    pub fn dns_names_truncated(&self) -> bool {
        usize::from(self.dns_count) > self.stored
    }

    /// Stores a DNS name if capacity remains; always counts it.
    pub(crate) fn push_dns(&mut self, name: &[u8]) {
        self.dns_count = self.dns_count.saturating_add(1);
        if let Some(slot) = self.dns_names.get_mut(self.stored) {
            *slot = BoundedBytes::from_slice(name);
            self.stored = self.stored.saturating_add(1);
        }
    }
}

/// Fixed-size summary of one X.509 certificate.
///
/// Estimated size: about 1.9 KiB, dominated by the SAN DNS name buffers
/// (`MAX_DNS_NAMES * MAX_DNS_NAME_LEN`) and the two raw names (estimate, not
/// measured).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateSummary {
    /// Certificate version.
    pub version: CertificateVersion,
    /// Serial number INTEGER content octets (sign octet included if present).
    pub serial: BoundedBytes<MAX_SERIAL_LEN>,
    /// Outer `signatureAlgorithm`, classified.
    pub signature_algorithm: SignatureAlgorithm,
    /// Outer `signatureAlgorithm` OID content octets.
    pub signature_algorithm_oid: BoundedBytes<MAX_OID_LEN>,
    /// `true` if the outer `signatureAlgorithm` and the TBSCertificate
    /// `signature` field are byte-identical, as RFC 5280 §4.1.1.2 requires.
    pub signature_algorithms_match: bool,
    /// Issuer name.
    pub issuer: NameSummary,
    /// Subject name.
    pub subject: NameSummary,
    /// Validity period.
    pub validity: Validity,
    /// Subject public key.
    pub public_key: PublicKeySummary,
    /// basicConstraints, if present.
    pub basic_constraints: Option<BasicConstraints>,
    /// keyUsage, if present.
    pub key_usage: Option<KeyUsage>,
    /// extendedKeyUsage, if present.
    pub extended_key_usage: Option<ExtendedKeyUsage>,
    /// subjectAltName, if present.
    pub subject_alt_names: Option<SubjectAltNames>,
    /// `true` if the issuer and subject `Name` DER encodings are identical
    /// (compared over the full, untruncated input). This is the RFC 5280
    /// "self-issued" property; it is commonly used as a self-signed
    /// indicator but no signature is verified.
    pub self_issued: bool,
    /// Number of extensions present.
    pub extension_count: u16,
    /// Number of critical extensions whose content this crate does not
    /// interpret.
    pub uninterpreted_critical_extensions: u16,
    /// SHA-256 over the complete certificate DER. `Some` only when the
    /// `fingerprint` feature is enabled.
    pub fingerprint_sha256: Option<[u8; 32]>,
}

impl CertificateSummary {
    /// `true` if basicConstraints is present with `cA = TRUE`.
    #[must_use]
    pub fn is_ca(&self) -> bool {
        self.basic_constraints.is_some_and(|bc| bc.ca)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_mapping() {
        assert_eq!(CertificateVersion::from_raw(0), CertificateVersion::V1);
        assert_eq!(CertificateVersion::from_raw(2), CertificateVersion::V3);
        assert_eq!(CertificateVersion::from_raw(9), CertificateVersion::Other(9));
    }

    #[test]
    fn san_capacity_and_counting() {
        let mut san = SubjectAltNames::new(false);
        for _ in 0..MAX_DNS_NAMES {
            san.push_dns(b"a.example.test");
        }
        assert!(!san.dns_names_truncated());
        san.push_dns(b"b.example.test");
        assert_eq!(usize::from(san.dns_count), MAX_DNS_NAMES + 1);
        assert_eq!(san.dns_names().len(), MAX_DNS_NAMES);
        assert!(san.dns_names_truncated());
    }

    #[test]
    fn key_usage_contains() {
        let ku = KeyUsage {
            bits: KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN,
            critical: true,
        };
        assert!(ku.contains(KeyUsage::KEY_CERT_SIGN));
        assert!(!ku.contains(KeyUsage::KEY_ENCIPHERMENT));
    }
}
