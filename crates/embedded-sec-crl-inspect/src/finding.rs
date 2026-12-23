//! Typed findings with stable codes.

use core::fmt;

use crate::oid::SignatureAlgorithm;

/// Severity of a finding, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Property of the CRL a consumer must know about; not a defect.
    Info,
    /// Deviation from the RFC 5280 profile with little direct effect.
    Low,
    /// Weakens revocation checking or shows a faulty issuer.
    Medium,
    /// The CRL must not be relied on as it stands.
    High,
}

/// One observation about a CRL. Carries counts, positions and times only,
/// never names or serial numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The evaluation time is after nextUpdate (§5.1.2.5).
    Stale {
        /// nextUpdate, Unix seconds.
        next_update: i64,
        /// Evaluation time, Unix seconds.
        now: i64,
    },
    /// nextUpdate is absent although issuers must include it (§5.1.2.5).
    NextUpdateMissing,
    /// thisUpdate is after the evaluation time (§5.1.2.4).
    ThisUpdateInFuture {
        /// thisUpdate, Unix seconds.
        this_update: i64,
        /// Evaluation time, Unix seconds.
        now: i64,
    },
    /// nextUpdate is earlier than thisUpdate.
    NextUpdateBeforeThisUpdate {
        /// thisUpdate, Unix seconds.
        this_update: i64,
        /// nextUpdate, Unix seconds.
        next_update: i64,
    },
    /// The version field is present but does not say v2 (§5.1.2.1).
    InvalidVersion(u8),
    /// A v1 CRL, without extensions. RFC 5280 §5 requires v2 with CRL Number
    /// and Authority Key Identifier, which v1 cannot carry; their absence is
    /// not reported separately.
    Version1,
    /// A v1 CRL carries CRL or entry extensions (§5.1, §5.1.2.7).
    ExtensionsInV1 {
        /// The crlExtensions field is present.
        crl_extensions: bool,
        /// Entries with extensions.
        entries: u32,
    },
    /// A critical extension this crate does not process (§5.2, §5.3): the CRL
    /// must not be used to determine certificate status.
    /// [`crate::Crl::first_unprocessed_critical_extension`] has the OID.
    UnknownCriticalExtension {
        /// Such CRL extensions.
        crl_extensions: u32,
        /// Entries with such an extension.
        entries: u32,
    },
    /// Recognised extensions with the wrong critical flag (§5.2.1–§5.2.7,
    /// §5.3.1–§5.3.3).
    WrongCriticality {
        /// Such CRL extensions.
        crl_extensions: u32,
        /// Entries with such an extension.
        entries: u32,
    },
    /// Two entries name the same certificate (§5.1.2.6). The first pair found
    /// is reported.
    DuplicateSerial {
        /// Zero-based position of the earlier entry.
        first: u32,
        /// Zero-based position of the later entry.
        second: u32,
    },
    /// The duplicate check ran out of its work budget.
    DuplicateCheckIncomplete,
    /// This is a delta CRL (§5.2.4).
    DeltaCrl,
    /// removeFromCRL in a CRL that is not a delta CRL (§5.3.1).
    RemoveFromCrlInBase {
        /// Affected entries.
        entries: u32,
    },
    /// The CRL issuer is not the expected one (byte comparison).
    IssuerMismatch,
    /// Outer signatureAlgorithm and signed signature field differ (§5.1.1.2).
    SignatureAlgorithmMismatch,
    /// The CRL is signed with an MD2, MD5 or SHA-1 based algorithm.
    WeakSignatureAlgorithm(SignatureAlgorithm),
    /// The hash function of the signature is not known to this crate: the
    /// algorithm is unknown, or it is RSASSA-PSS, which names the hash in
    /// parameters that are not decoded. It may be a broken one (SHA-1 is the
    /// default of RSASSA-PSS, RFC 4055 §3.1).
    SignatureHashUnknown(SignatureAlgorithm),
    /// CRL Number is absent (§5.2.3).
    CrlNumberMissing,
    /// Authority Key Identifier is absent or has no keyIdentifier (§5.2.1).
    KeyIdentifierMissing,
    /// GeneralizedTime was used for a date UTCTime must carry (§5.1.2.4).
    TimeEncoding {
        /// thisUpdate or nextUpdate is affected.
        update_times: bool,
        /// Entries whose revocationDate is affected.
        entries: u32,
    },
    /// Serials with redundant leading octets (X.690 §8.3.2).
    NonMinimalSerial {
        /// Affected entries.
        entries: u32,
    },
    /// Reason codes RFC 5280 does not assign (§5.3.1).
    UnknownReason {
        /// Affected entries.
        entries: u32,
    },
    /// An issuing distribution point limits the scope (§5.2.5).
    ScopedByIdp,
    /// More than one `onlyContains…Certs` flag is set (§5.2.5).
    ConflictingIdpScope,
    /// This is an indirect CRL (§5.2.5, §5.3.3).
    IndirectCrl,
    /// certificateIssuer entries in a CRL not marked indirect (§5.3.3).
    CertificateIssuerOutsideIndirect {
        /// Affected entries.
        entries: u32,
    },
}

impl Finding {
    /// Stable identifier for reports and suppression lists.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Stale { .. } => "CRL-STALE",
            Self::NextUpdateMissing => "CRL-NO-NEXT-UPDATE",
            Self::ThisUpdateInFuture { .. } => "CRL-THIS-UPDATE-FUTURE",
            Self::NextUpdateBeforeThisUpdate { .. } => "CRL-NEXT-BEFORE-THIS",
            Self::InvalidVersion(_) => "CRL-VERSION-INVALID",
            Self::Version1 => "CRL-VERSION-1",
            Self::ExtensionsInV1 { .. } => "CRL-V1-EXTENSIONS",
            Self::UnknownCriticalExtension { .. } => "CRL-CRITICAL-UNKNOWN-EXT",
            Self::WrongCriticality { .. } => "CRL-EXT-CRITICALITY",
            Self::DuplicateSerial { .. } => "CRL-DUPLICATE-SERIAL",
            Self::DuplicateCheckIncomplete => "CRL-DUPLICATE-CHECK-INCOMPLETE",
            Self::DeltaCrl => "CRL-DELTA",
            Self::RemoveFromCrlInBase { .. } => "CRL-REMOVE-FROM-BASE",
            Self::IssuerMismatch => "CRL-ISSUER-MISMATCH",
            Self::SignatureAlgorithmMismatch => "CRL-SIGALG-MISMATCH",
            Self::WeakSignatureAlgorithm(_) => "CRL-WEAK-SIGNATURE-ALG",
            Self::SignatureHashUnknown(_) => "CRL-SIGNATURE-HASH-UNKNOWN",
            Self::CrlNumberMissing => "CRL-NO-CRL-NUMBER",
            Self::KeyIdentifierMissing => "CRL-NO-KEY-ID",
            Self::TimeEncoding { .. } => "CRL-TIME-ENCODING",
            Self::NonMinimalSerial { .. } => "CRL-SERIAL-NOT-DER",
            Self::UnknownReason { .. } => "CRL-UNKNOWN-REASON",
            Self::ScopedByIdp => "CRL-IDP-SCOPED",
            Self::ConflictingIdpScope => "CRL-IDP-SCOPE-CONFLICT",
            Self::IndirectCrl => "CRL-INDIRECT",
            Self::CertificateIssuerOutsideIndirect { .. } => "CRL-CERT-ISSUER-NOT-INDIRECT",
        }
    }

    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Stale { .. }
            | Self::NextUpdateBeforeThisUpdate { .. }
            | Self::UnknownCriticalExtension { .. }
            | Self::IssuerMismatch
            | Self::SignatureAlgorithmMismatch => Severity::High,
            Self::WeakSignatureAlgorithm(algorithm) => match algorithm {
                SignatureAlgorithm::Md2WithRsa | SignatureAlgorithm::Md5WithRsa => Severity::High,
                _ => Severity::Medium,
            },
            Self::NextUpdateMissing
            | Self::ThisUpdateInFuture { .. }
            | Self::InvalidVersion(_)
            | Self::ExtensionsInV1 { .. }
            | Self::DuplicateSerial { .. }
            | Self::RemoveFromCrlInBase { .. }
            | Self::ConflictingIdpScope
            | Self::CertificateIssuerOutsideIndirect { .. } => Severity::Medium,
            Self::Version1
            | Self::WrongCriticality { .. }
            | Self::CrlNumberMissing
            | Self::KeyIdentifierMissing
            | Self::TimeEncoding { .. }
            | Self::NonMinimalSerial { .. }
            | Self::UnknownReason { .. } => Severity::Low,
            Self::SignatureHashUnknown(_)
            | Self::DuplicateCheckIncomplete
            | Self::DeltaCrl
            | Self::ScopedByIdp
            | Self::IndirectCrl => Severity::Info,
        }
    }

    /// Short, stable, lowercase description.
    #[must_use]
    pub const fn description(&self) -> &'static str {
        match self {
            Self::Stale { .. } => "crl is past its nextupdate time",
            Self::NextUpdateMissing => "nextupdate is missing",
            Self::ThisUpdateInFuture { .. } => "thisupdate is in the future",
            Self::NextUpdateBeforeThisUpdate { .. } => "nextupdate precedes thisupdate",
            Self::InvalidVersion(_) => "version field does not say v2",
            Self::Version1 => "v1 crl; rfc 5280 requires v2",
            Self::ExtensionsInV1 { .. } => "v1 crl carries extensions",
            Self::UnknownCriticalExtension { .. } => {
                "critical extension not processed; crl must not be used for status"
            }
            Self::WrongCriticality { .. } => "extension has the wrong critical flag",
            Self::DuplicateSerial { .. } => "certificate is listed more than once",
            Self::DuplicateCheckIncomplete => "duplicate check stopped at its work budget",
            Self::DeltaCrl => "delta crl: lists changes only",
            Self::RemoveFromCrlInBase { .. } => "removefromcrl in a crl that is not a delta",
            Self::IssuerMismatch => "crl issuer is not the expected issuer",
            Self::SignatureAlgorithmMismatch => "signature algorithm fields differ",
            Self::WeakSignatureAlgorithm(_) => "signature uses a broken hash function",
            Self::SignatureHashUnknown(_) => "hash function of the signature is not known",
            Self::CrlNumberMissing => "crl number is missing",
            Self::KeyIdentifierMissing => "authority key identifier has no key identifier",
            Self::TimeEncoding { .. } => "generalizedtime used for a date before 2050",
            Self::NonMinimalSerial { .. } => "serial number is not minimally encoded",
            Self::UnknownReason { .. } => "reason code is not assigned",
            Self::ScopedByIdp => "scope limited by issuing distribution point",
            Self::ConflictingIdpScope => "issuing distribution point sets conflicting scopes",
            Self::IndirectCrl => "indirect crl: entries may belong to other issuers",
            Self::CertificateIssuerOutsideIndirect { .. } => {
                "certificateissuer entry in a crl not marked indirect"
            }
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.description())
    }
}

/// Capacity of [`Findings`]; larger than the number of finding kinds, each of
/// which is reported at most once per CRL.
pub const MAX_FINDINGS: usize = 32;

/// Fixed-capacity list of findings, in the order they were made.
#[derive(Debug, Clone)]
pub struct Findings {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
}

impl Findings {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
        }
    }

    pub(crate) fn push_if(&mut self, condition: bool, finding: Finding) {
        if !condition {
            return;
        }
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        }
    }

    /// The findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.items.iter().flatten()
    }

    /// Number of findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if there is no finding. This does **not** mean the CRL is
    /// authentic: signatures are not verified.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Highest severity present.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;
    use std::vec::Vec;

    /// One value per variant.
    fn every_kind() -> [Finding; 26] {
        [
            Finding::Stale { next_update: 0, now: 1 },
            Finding::NextUpdateMissing,
            Finding::ThisUpdateInFuture { this_update: 1, now: 0 },
            Finding::NextUpdateBeforeThisUpdate { this_update: 1, next_update: 0 },
            Finding::InvalidVersion(0),
            Finding::Version1,
            Finding::ExtensionsInV1 { crl_extensions: true, entries: 0 },
            Finding::UnknownCriticalExtension { crl_extensions: 1, entries: 0 },
            Finding::WrongCriticality { crl_extensions: 1, entries: 0 },
            Finding::DuplicateSerial { first: 0, second: 1 },
            Finding::DuplicateCheckIncomplete,
            Finding::DeltaCrl,
            Finding::RemoveFromCrlInBase { entries: 1 },
            Finding::IssuerMismatch,
            Finding::SignatureAlgorithmMismatch,
            Finding::WeakSignatureAlgorithm(SignatureAlgorithm::Sha1WithRsa),
            Finding::SignatureHashUnknown(SignatureAlgorithm::RsaPss),
            Finding::CrlNumberMissing,
            Finding::KeyIdentifierMissing,
            Finding::TimeEncoding { update_times: true, entries: 0 },
            Finding::NonMinimalSerial { entries: 1 },
            Finding::UnknownReason { entries: 1 },
            Finding::ScopedByIdp,
            Finding::ConflictingIdpScope,
            Finding::IndirectCrl,
            Finding::CertificateIssuerOutsideIndirect { entries: 1 },
        ]
    }

    #[test]
    fn codes_are_unique_and_prefixed() {
        let mut codes: Vec<&str> = every_kind().iter().map(Finding::code).collect();
        assert!(codes.iter().all(|c| c.starts_with("CRL-")));
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), 26);
    }

    #[test]
    fn every_kind_fits_and_overflow_is_ignored() {
        let mut list = Findings::new();
        assert!(list.is_empty());
        assert_eq!(list.highest_severity(), None);
        for finding in every_kind() {
            list.push_if(true, finding);
        }
        assert_eq!(list.len(), 26);
        assert_eq!(list.iter().count(), 26);
        assert_eq!(list.highest_severity(), Some(Severity::High));
        for _ in 0..MAX_FINDINGS {
            list.push_if(true, Finding::DeltaCrl);
        }
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.iter().count(), MAX_FINDINGS);
    }

    #[test]
    fn push_if_respects_the_condition() {
        let mut list = Findings::new();
        list.push_if(false, Finding::DeltaCrl);
        assert!(list.is_empty());
    }

    #[test]
    fn display_and_severity() {
        assert_eq!(
            Finding::NextUpdateMissing.to_string(),
            "CRL-NO-NEXT-UPDATE: nextupdate is missing"
        );
        for finding in every_kind() {
            assert_eq!(finding.description(), finding.description().to_lowercase());
            assert!(format!("{finding}").starts_with(finding.code()));
        }
        assert_eq!(
            Finding::WeakSignatureAlgorithm(SignatureAlgorithm::Md5WithRsa).severity(),
            Severity::High
        );
        assert_eq!(
            Finding::WeakSignatureAlgorithm(SignatureAlgorithm::EcdsaWithSha1).severity(),
            Severity::Medium
        );
        assert!(Severity::Info < Severity::Low && Severity::Medium < Severity::High);
    }
}
