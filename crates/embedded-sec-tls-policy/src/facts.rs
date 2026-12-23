//! Inputs: negotiated session parameters and certificate facts.
//!
//! These types are defined here (not imported from
//! `embedded-sec-certificate-summary`) so the packages stay independent.
//! Mapping from that crate's `CertificateSummary`:
//!
//! | `CertificateFacts` field | `CertificateSummary` source |
//! |---|---|
//! | `not_before` / `not_after` | `validity.not_before` / `validity.not_after` |
//! | `signature_algorithm` | `signature_algorithm` (same variant names) |
//! | `public_key` | `public_key.algorithm` + `public_key.key_bits` (`Rsa`/`RsaPss` → `Rsa { bits }`, `Ec` → `Ec { bits }`) |
//! | `is_ca` | `is_ca()` |
//! | `self_issued` | `self_issued` |
//! | `san_present` | `subject_alt_names.is_some()` |
//! | `dns_names` | `subject_alt_names.dns_names()` → `as_str()`, **skipping truncated entries** |
//! | `dns_names_complete` | `!subject_alt_names.dns_names_truncated()` |
//! | `common_name` | `subject.common_name` → `as_str()` (skip if truncated) |

/// Observed, negotiated parameters of one (D)TLS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NegotiatedParams<'a> {
    /// Negotiated protocol version wire value (for TLS 1.3: `0x0304`).
    pub protocol_version: u16,
    /// Negotiated cipher suite IANA code point.
    pub cipher_suite: u16,
    /// Key-exchange named group, if known.
    pub named_group: Option<u16>,
    /// Signature scheme used by the server in its handshake signature, if known.
    pub signature_scheme: Option<u16>,
    /// Negotiated ALPN protocol identifier, if any (RFC 7301).
    pub alpn: Option<&'a [u8]>,
    /// Whether the client sent `server_name` (RFC 6066 §3).
    pub sni_present: bool,
}

impl<'a> NegotiatedParams<'a> {
    /// Creates parameters with only version and suite known.
    #[must_use]
    pub const fn new(protocol_version: u16, cipher_suite: u16) -> Self {
        Self {
            protocol_version,
            cipher_suite,
            named_group: None,
            signature_scheme: None,
            alpn: None,
            sni_present: false,
        }
    }

    /// Sets the named group.
    #[must_use]
    pub const fn with_named_group(mut self, group: u16) -> Self {
        self.named_group = Some(group);
        self
    }

    /// Sets the signature scheme.
    #[must_use]
    pub const fn with_signature_scheme(mut self, scheme: u16) -> Self {
        self.signature_scheme = Some(scheme);
        self
    }

    /// Sets the ALPN protocol identifier.
    #[must_use]
    pub const fn with_alpn(mut self, alpn: &'a [u8]) -> Self {
        self.alpn = Some(alpn);
        self
    }

    /// Sets whether SNI was present.
    #[must_use]
    pub const fn with_sni(mut self, present: bool) -> Self {
        self.sni_present = present;
        self
    }
}

/// Certificate signature algorithm (mirrors
/// `embedded_sec_certificate_summary::SignatureAlgorithm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// md2WithRSAEncryption.
    Md2WithRsa,
    /// md5WithRSAEncryption.
    Md5WithRsa,
    /// sha1WithRSAEncryption.
    Sha1WithRsa,
    /// sha256WithRSAEncryption.
    Sha256WithRsa,
    /// sha384WithRSAEncryption.
    Sha384WithRsa,
    /// sha512WithRSAEncryption.
    Sha512WithRsa,
    /// RSASSA-PSS (hash in parameters, not evaluated).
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
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
    /// Unknown algorithm.
    Unknown,
}

impl SignatureAlgorithm {
    /// `true` for MD2, MD5 and SHA-1 based algorithms (collision-prone;
    /// RFC 6151, RFC 6194, RFC 9155).
    ///
    /// `false` for [`RsaPss`](Self::RsaPss) and [`Unknown`](Self::Unknown),
    /// although their hash is not known.
    #[must_use]
    pub const fn has_weak_hash(self) -> bool {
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

/// Subject public key as relevant to policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyInfo {
    /// RSA key with modulus size in bits.
    Rsa {
        /// Modulus bit length.
        bits: u32,
    },
    /// EC key with curve field size in bits (0 if unknown).
    Ec {
        /// Curve size in bits.
        bits: u32,
    },
    /// Ed25519 key.
    Ed25519,
    /// Ed448 key.
    Ed448,
    /// Any other key type.
    Unknown,
}

/// Certificate metadata to evaluate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateFacts<'a> {
    /// notBefore, Unix seconds.
    pub not_before: i64,
    /// notAfter, Unix seconds (inclusive).
    pub not_after: i64,
    /// Signature algorithm.
    pub signature_algorithm: SignatureAlgorithm,
    /// Subject public key.
    pub public_key: PublicKeyInfo,
    /// basicConstraints cA flag.
    pub is_ca: bool,
    /// Issuer and subject names are identical.
    pub self_issued: bool,
    /// A subjectAltName extension is present.
    pub san_present: bool,
    /// SAN `dNSName` values (complete, untruncated strings only).
    pub dns_names: &'a [&'a str],
    /// `false` if the source had more DNS names than `dns_names` holds; a
    /// hostname mismatch is then reported as inconclusive.
    pub dns_names_complete: bool,
    /// Subject commonName, if extracted.
    pub common_name: Option<&'a str>,
}

impl<'a> CertificateFacts<'a> {
    /// Creates facts with the mandatory fields; flags default to `false`,
    /// name lists to empty and `dns_names_complete` to `true`.
    #[must_use]
    pub const fn new(
        not_before: i64,
        not_after: i64,
        signature_algorithm: SignatureAlgorithm,
        public_key: PublicKeyInfo,
    ) -> Self {
        Self {
            not_before,
            not_after,
            signature_algorithm,
            public_key,
            is_ca: false,
            self_issued: false,
            san_present: false,
            dns_names: &[],
            dns_names_complete: true,
            common_name: None,
        }
    }

    /// Sets the SAN DNS names and marks the SAN extension present.
    #[must_use]
    pub const fn with_dns_names(mut self, names: &'a [&'a str]) -> Self {
        self.dns_names = names;
        self.san_present = true;
        self
    }

    /// Sets the commonName.
    #[must_use]
    pub const fn with_common_name(mut self, cn: &'a str) -> Self {
        self.common_name = Some(cn);
        self
    }

    /// Sets the CA flag.
    #[must_use]
    pub const fn with_ca(mut self, is_ca: bool) -> Self {
        self.is_ca = is_ca;
        self
    }

    /// Sets the self-issued flag.
    #[must_use]
    pub const fn with_self_issued(mut self, self_issued: bool) -> Self {
        self.self_issued = self_issued;
        self
    }
}

/// Position of a certificate in the presented chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChainPosition {
    /// End-entity (server) certificate.
    Leaf,
    /// Intermediate CA certificate.
    Intermediate,
    /// Root / trust-anchor certificate as presented.
    Root,
}

/// Caller-supplied context for certificate evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateContext<'a> {
    /// Current time, Unix seconds, from the caller's trusted clock.
    pub now_unix: i64,
    /// Hostname the client intended to reach (reference identifier).
    pub expected_hostname: Option<&'a str>,
    /// Position in the chain.
    pub position: ChainPosition,
}

impl<'a> CertificateContext<'a> {
    /// Creates a context.
    #[must_use]
    pub const fn new(now_unix: i64, position: ChainPosition, expected_hostname: Option<&'a str>) -> Self {
        Self {
            now_unix,
            expected_hostname,
            position,
        }
    }
}
