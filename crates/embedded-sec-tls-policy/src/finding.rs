//! Typed findings and a fixed-capacity findings list.

use core::fmt;

use crate::facts::SignatureAlgorithm;
use crate::protocol::ProtocolVersion;

/// Severity of a finding, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no direct weakness.
    Info,
    /// Advisory / hardening opportunity.
    Low,
    /// Weakness worth fixing.
    Medium,
    /// Serious weakness.
    High,
    /// Broken or prohibited configuration.
    Critical,
}

/// What was observed. Variants carry only code points, sizes and times —
/// never certificate contents or hostnames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    // --- session ---
    /// Protocol deprecated or prohibited by RFC 6176 / RFC 7568 / RFC 8996.
    DeprecatedProtocol(ProtocolVersion),
    /// Protocol below the policy minimum (but not deprecated by RFC).
    BelowMinimumProtocol(ProtocolVersion),
    /// Protocol version wire value not recognised.
    UnknownProtocol(u16),
    /// TLS 1.3 suite with a pre-1.3 protocol, or vice versa.
    ProtocolCipherMismatch {
        /// Observed protocol.
        protocol: ProtocolVersion,
        /// Observed suite.
        cipher_suite: u16,
    },
    /// Cipher suite not in this crate's table.
    UnknownCipherSuite(u16),
    /// A signalling value (SCSV) reported as the negotiated suite.
    SignalingCipherSuite(u16),
    /// No encryption (NULL cipher).
    NullCipher(u16),
    /// Export-grade suite.
    ExportCipher(u16),
    /// RC4 suite (prohibited by RFC 7465).
    Rc4Cipher(u16),
    /// Single-DES suite.
    DesCipher(u16),
    /// Triple-DES suite (64-bit block cipher).
    TripleDesCipher(u16),
    /// Other obsolete cipher (RC2, IDEA).
    ObsoleteCipher(u16),
    /// Anonymous key exchange (no server authentication).
    AnonymousKeyExchange(u16),
    /// HMAC-MD5 record MAC.
    Md5Mac(u16),
    /// CBC-mode suite with HMAC-SHA1 (advisory; prefer AEAD, RFC 9325 §4.2).
    CbcWithSha1(u16),
    /// Key exchange without forward secrecy (static RSA, static ECDH, plain PSK).
    NoForwardSecrecy(u16),
    /// Suite not marked "Recommended" in the IANA registry.
    NotRecommendedCipherSuite(u16),
    /// Named group smaller than policy minimum.
    WeakNamedGroup {
        /// Group code point.
        group: u16,
        /// Group size used for comparison.
        bits: u16,
    },
    /// Named group marked "D" (discouraged) by IANA.
    DiscouragedNamedGroup(u16),
    /// Named group not in this crate's table.
    UnknownNamedGroup(u16),
    /// Handshake signature scheme uses MD5 or SHA-1 (RFC 9155).
    WeakSignatureScheme(u16),
    /// Signature scheme not in this crate's table.
    UnknownSignatureScheme(u16),
    /// Client did not send SNI while policy requires it.
    SniMissing,
    /// No ALPN negotiated while policy requires it.
    AlpnMissing,
    /// ALPN identifier empty or longer than 255 octets (RFC 7301 §3.1).
    MalformedAlpn,

    // --- certificate ---
    /// notAfter is earlier than notBefore.
    InvalidValidityPeriod,
    /// Certificate expired (beyond allowed clock skew).
    Expired {
        /// notAfter, Unix seconds.
        not_after: i64,
        /// Evaluation time, Unix seconds.
        now: i64,
    },
    /// Certificate not yet valid (beyond allowed clock skew).
    NotYetValid {
        /// notBefore, Unix seconds.
        not_before: i64,
        /// Evaluation time, Unix seconds.
        now: i64,
    },
    /// Leaf validity period longer than policy maximum.
    ValidityTooLong {
        /// notAfter − notBefore in seconds.
        period_secs: u64,
        /// Policy maximum.
        max_secs: u64,
    },
    /// RSA modulus shorter than policy minimum.
    ShortRsaKey {
        /// Observed bits.
        bits: u32,
        /// Policy minimum.
        min: u32,
    },
    /// EC key smaller than policy minimum (or unknown curve size 0).
    WeakEcKey {
        /// Observed bits.
        bits: u32,
        /// Policy minimum.
        min: u32,
    },
    /// Public key algorithm not recognised.
    UnknownKeyAlgorithm,
    /// Certificate signed with an MD2/MD5/SHA-1 based algorithm.
    WeakSignatureHash(SignatureAlgorithm),
    /// Certificate signed with RSASSA-PSS, whose hash is in parameters that
    /// [`crate::CertificateFacts`] does not carry. It may be SHA-1, the
    /// default (RFC 4055 §3.1).
    SignatureHashNotEvaluated,
    /// Certificate signature algorithm not recognised.
    UnknownSignatureAlgorithm,
    /// Leaf has no subjectAltName.
    MissingSubjectAltName,
    /// No presented identifier matches the expected hostname.
    HostnameMismatch,
    /// No stored identifier matched, but the DNS name list was incomplete.
    HostnameCheckInconclusive,
    /// The expected hostname is not a valid DNS name.
    InvalidReferenceHostname,
    /// The expected host is an IP literal; IP-ID checks are out of scope.
    IpIdentityNotChecked,
    /// Leaf is self-issued while policy disallows it.
    SelfIssuedLeaf,
    /// Leaf carries basicConstraints cA = TRUE.
    CaCertificateAsLeaf,
}

impl FindingKind {
    /// Default severity for this kind.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::DeprecatedProtocol(p) => match p {
                ProtocolVersion::Ssl2 | ProtocolVersion::Ssl3 => Severity::Critical,
                _ => Severity::High,
            },
            Self::NullCipher(_)
            | Self::ExportCipher(_)
            | Self::Rc4Cipher(_)
            | Self::AnonymousKeyExchange(_) => Severity::Critical,
            Self::DesCipher(_)
            | Self::ObsoleteCipher(_)
            | Self::Md5Mac(_)
            | Self::ProtocolCipherMismatch { .. }
            | Self::SignalingCipherSuite(_)
            | Self::WeakNamedGroup { .. }
            | Self::WeakSignatureScheme(_)
            | Self::Expired { .. }
            | Self::NotYetValid { .. }
            | Self::InvalidValidityPeriod
            | Self::ShortRsaKey { .. }
            | Self::WeakEcKey { .. }
            | Self::HostnameMismatch
            | Self::SelfIssuedLeaf => Severity::High,
            Self::WeakSignatureHash(alg) => match alg {
                SignatureAlgorithm::Md2WithRsa | SignatureAlgorithm::Md5WithRsa => {
                    Severity::Critical
                }
                _ => Severity::High,
            },
            Self::BelowMinimumProtocol(_)
            | Self::TripleDesCipher(_)
            | Self::DiscouragedNamedGroup(_)
            | Self::ValidityTooLong { .. }
            | Self::MissingSubjectAltName
            | Self::CaCertificateAsLeaf => Severity::Medium,
            Self::CbcWithSha1(_)
            | Self::NoForwardSecrecy(_)
            | Self::SniMissing
            | Self::AlpnMissing
            | Self::MalformedAlpn
            | Self::HostnameCheckInconclusive => Severity::Low,
            Self::UnknownProtocol(_)
            | Self::UnknownCipherSuite(_)
            | Self::NotRecommendedCipherSuite(_)
            | Self::UnknownNamedGroup(_)
            | Self::UnknownSignatureScheme(_)
            | Self::UnknownKeyAlgorithm
            | Self::SignatureHashNotEvaluated
            | Self::UnknownSignatureAlgorithm
            | Self::InvalidReferenceHostname
            | Self::IpIdentityNotChecked => Severity::Info,
        }
    }

    /// Short, stable, lowercase description.
    #[must_use]
    pub const fn description(&self) -> &'static str {
        match self {
            Self::DeprecatedProtocol(_) => "deprecated protocol version",
            Self::BelowMinimumProtocol(_) => "protocol version below policy minimum",
            Self::UnknownProtocol(_) => "unknown protocol version",
            Self::ProtocolCipherMismatch { .. } => "cipher suite inconsistent with protocol version",
            Self::UnknownCipherSuite(_) => "unknown cipher suite",
            Self::SignalingCipherSuite(_) => "signalling value reported as negotiated cipher suite",
            Self::NullCipher(_) => "null encryption cipher suite",
            Self::ExportCipher(_) => "export-grade cipher suite",
            Self::Rc4Cipher(_) => "rc4 cipher suite",
            Self::DesCipher(_) => "single-des cipher suite",
            Self::TripleDesCipher(_) => "triple-des cipher suite",
            Self::ObsoleteCipher(_) => "obsolete block cipher",
            Self::AnonymousKeyExchange(_) => "anonymous key exchange",
            Self::Md5Mac(_) => "hmac-md5 record mac",
            Self::CbcWithSha1(_) => "cbc mode with hmac-sha1",
            Self::NoForwardSecrecy(_) => "key exchange without forward secrecy",
            Self::NotRecommendedCipherSuite(_) => "cipher suite not iana-recommended",
            Self::WeakNamedGroup { .. } => "key exchange group below policy minimum",
            Self::DiscouragedNamedGroup(_) => "key exchange group discouraged by iana",
            Self::UnknownNamedGroup(_) => "unknown key exchange group",
            Self::WeakSignatureScheme(_) => "handshake signature uses md5 or sha-1",
            Self::UnknownSignatureScheme(_) => "unknown signature scheme",
            Self::SniMissing => "server name indication missing",
            Self::AlpnMissing => "alpn not negotiated",
            Self::MalformedAlpn => "malformed alpn identifier",
            Self::InvalidValidityPeriod => "certificate notafter precedes notbefore",
            Self::Expired { .. } => "certificate expired",
            Self::NotYetValid { .. } => "certificate not yet valid",
            Self::ValidityTooLong { .. } => "certificate validity period exceeds policy",
            Self::ShortRsaKey { .. } => "rsa key shorter than policy minimum",
            Self::WeakEcKey { .. } => "ec key smaller than policy minimum",
            Self::UnknownKeyAlgorithm => "unknown public key algorithm",
            Self::WeakSignatureHash(_) => "certificate signature uses a weak hash",
            Self::SignatureHashNotEvaluated => "hash of rsassa-pss certificate signature not evaluated",
            Self::UnknownSignatureAlgorithm => "unknown certificate signature algorithm",
            Self::MissingSubjectAltName => "certificate has no subjectaltname",
            Self::HostnameMismatch => "certificate does not match expected hostname",
            Self::HostnameCheckInconclusive => "hostname check inconclusive (name list truncated)",
            Self::InvalidReferenceHostname => "expected hostname is not a valid dns name",
            Self::IpIdentityNotChecked => "ip address identity not checked",
            Self::SelfIssuedLeaf => "self-issued leaf certificate",
            Self::CaCertificateAsLeaf => "ca certificate used as leaf",
        }
    }
}

/// One finding: what was observed and how severe it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was observed.
    pub kind: FindingKind,
    /// Severity (defaults to [`FindingKind::severity`]).
    pub severity: Severity,
}

impl Finding {
    /// Creates a finding with the kind's default severity.
    #[must_use]
    pub const fn new(kind: FindingKind) -> Self {
        Self {
            severity: kind.severity(),
            kind,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.severity, self.kind.description())
    }
}

/// Fixed-capacity list of findings. When full, further findings are counted
/// in [`Findings::dropped`] instead of stored.
///
/// RAM: `N * size_of::<Option<Finding>>()` (≈ 32 bytes each on 32/64-bit
/// targets, estimate) plus two counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Creates an empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Appends a finding with default severity. Returns `false` (and counts
    /// it as dropped) when full.
    pub fn push(&mut self, kind: FindingKind) -> bool {
        self.push_finding(Finding::new(kind))
    }

    /// Appends a finding. Returns `false` (and counts it as dropped) when full.
    pub fn push_finding(&mut self, finding: Finding) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Iterates over stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// `true` if any stored finding has exactly this kind.
    #[must_use]
    pub fn contains(&self, kind: &FindingKind) -> bool {
        self.iter().any(|f| f.kind == *kind)
    }

    /// Highest stored severity, if any.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(|f| f.severity).max()
    }

    /// Removes all findings and resets the dropped counter.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_and_dropped() {
        let mut f = Findings::<1>::new();
        assert!(f.push(FindingKind::SniMissing));
        assert!(!f.push(FindingKind::AlpnMissing));
        assert!(!f.push(FindingKind::MalformedAlpn));
        assert_eq!(f.len(), 1);
        assert_eq!(f.dropped(), 2);
        assert!(f.contains(&FindingKind::SniMissing));
        assert!(!f.contains(&FindingKind::AlpnMissing));
        f.clear();
        assert!(f.is_empty());
        assert_eq!(f.dropped(), 0);
    }

    #[test]
    fn zero_capacity_drops_everything() {
        let mut f = Findings::<0>::new();
        assert!(!f.push(FindingKind::SniMissing));
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.iter().count(), 0);
    }

    #[test]
    fn severities() {
        assert_eq!(
            FindingKind::DeprecatedProtocol(ProtocolVersion::Ssl3).severity(),
            Severity::Critical
        );
        assert_eq!(
            FindingKind::DeprecatedProtocol(ProtocolVersion::Tls10).severity(),
            Severity::High
        );
        assert!(Severity::Critical > Severity::Info);
        let mut f = Findings::<4>::new();
        f.push(FindingKind::CbcWithSha1(0x002F));
        f.push(FindingKind::Rc4Cipher(0x0005));
        assert_eq!(f.max_severity(), Some(Severity::Critical));
    }

    #[test]
    fn display_uses_description() {
        let text = std::format!("{}", Finding::new(FindingKind::HostnameMismatch));
        assert_eq!(text, "High: certificate does not match expected hostname");
    }
}
