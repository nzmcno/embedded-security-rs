//! Policy evaluation: turns message metadata into typed findings.
//!
//! Findings describe observed configuration and its risk. They never contain
//! community strings, user names or engine ID bytes.

use core::fmt;

use crate::{
    Error, ErrorStatus, Message, ParseOptions, PduFields, PduType, ScopedPduInfo, SecurityLevel,
    Version,
};

/// Finding severity (ordered: `Info < Low < Medium < High`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low risk or advisory heuristic.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
}

/// Caller-supplied evaluation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// GetBulk `max-repetitions` above this value yields
    /// [`Finding::BulkRepetitionsAboveLimit`]. Default 50 (an operator choice,
    /// not a value from any RFC).
    pub max_bulk_repetitions: i64,
    /// Report non-zero `error-status` values as [`Finding::ErrorStatus`].
    pub report_error_status: bool,
}

impl Policy {
    /// Default policy (see field documentation).
    pub const DEFAULT: Self = Self {
        max_bulk_repetitions: 50,
        report_error_status: true,
    };

    /// Same as [`Policy::DEFAULT`].
    #[must_use]
    pub const fn new() -> Self {
        Self::DEFAULT
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A typed finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The message is not well-formed SNMP/BER.
    Malformed(Error),
    /// The version is not 0, 1 or 3; the message was not interpreted.
    UnknownVersion(i64),
    /// SNMPv1/v2c: access is authenticated only by a cleartext community.
    CommunityAuthentication(Version),
    /// The community equals a caller-supplied known-default string.
    KnownDefaultCommunity,
    /// The PDU type is not defined for the message version.
    PduNotValidForVersion {
        /// Message version.
        version: Version,
        /// PDU type found.
        pdu: PduType,
    },
    /// A SetRequest (write operation) was observed.
    SetRequest,
    /// A PDU carried a non-zero `error-status`.
    ErrorStatus {
        /// The status.
        status: ErrorStatus,
        /// `error-index` (raw INTEGER).
        index: i64,
    },
    /// GetBulk `max-repetitions` above policy: large responses can be
    /// triggered by small requests (amplification-related observation).
    BulkRepetitionsAboveLimit {
        /// Observed `max-repetitions`.
        max_repetitions: i64,
        /// Policy limit.
        limit: i64,
    },
    /// SNMPv3 without authentication or privacy.
    V3NoAuthNoPriv {
        /// Empty authoritative engine ID: USM discovery (RFC 3414 §4), which
        /// is expected to be noAuthNoPriv.
        discovery: bool,
    },
    /// SNMPv3 authenticated but not encrypted.
    V3AuthNoPriv,
    /// SNMPv3 privFlag set without authFlag (invalid, RFC 3412 §7.2).
    V3PrivWithoutAuth,
    /// The privFlag does not match the form of `msgData`.
    V3PrivacyMismatch {
        /// privFlag value.
        privacy_flag: bool,
        /// Whether `msgData` is an `encryptedPDU`.
        encrypted: bool,
    },
}

impl Finding {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "snmp.malformed",
            Self::UnknownVersion(_) => "snmp.unknown_version",
            Self::CommunityAuthentication(_) => "snmp.community_authentication",
            Self::KnownDefaultCommunity => "snmp.known_default_community",
            Self::PduNotValidForVersion { .. } => "snmp.pdu_not_valid_for_version",
            Self::SetRequest => "snmp.set_request",
            Self::ErrorStatus { .. } => "snmp.error_status",
            Self::BulkRepetitionsAboveLimit { .. } => "snmp.bulk_repetitions_above_limit",
            Self::V3NoAuthNoPriv { .. } => "snmp.v3_no_auth_no_priv",
            Self::V3AuthNoPriv => "snmp.v3_auth_no_priv",
            Self::V3PrivWithoutAuth => "snmp.v3_priv_without_auth",
            Self::V3PrivacyMismatch { .. } => "snmp.v3_privacy_mismatch",
        }
    }

    /// Severity assigned by this crate (a documented judgement; callers may
    /// re-rank).
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::KnownDefaultCommunity => Severity::High,
            Self::CommunityAuthentication(_)
            | Self::SetRequest
            | Self::V3PrivWithoutAuth
            | Self::V3PrivacyMismatch { .. }
            | Self::V3NoAuthNoPriv { discovery: false } => Severity::Medium,
            Self::Malformed(_)
            | Self::PduNotValidForVersion { .. }
            | Self::BulkRepetitionsAboveLimit { .. }
            | Self::V3AuthNoPriv => Severity::Low,
            Self::UnknownVersion(_)
            | Self::ErrorStatus { .. }
            | Self::V3NoAuthNoPriv { discovery: true } => Severity::Info,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => write!(f, "malformed snmp message: {error}"),
            Self::UnknownVersion(version) => write!(f, "unknown snmp version {version}"),
            Self::CommunityAuthentication(version) => {
                write!(f, "{version:?} uses cleartext community authentication")
            }
            Self::KnownDefaultCommunity => {
                f.write_str("community matches a configured known-default string")
            }
            Self::PduNotValidForVersion { version, pdu } => {
                write!(f, "{pdu:?} pdu is not defined for {version:?}")
            }
            Self::SetRequest => f.write_str("set request (write operation) observed"),
            Self::ErrorStatus { status, index } => {
                write!(f, "error-status {status:?} at index {index}")
            }
            Self::BulkRepetitionsAboveLimit {
                max_repetitions,
                limit,
            } => write!(
                f,
                "getbulk max-repetitions {max_repetitions} above limit {limit}"
            ),
            Self::V3NoAuthNoPriv { discovery: true } => {
                f.write_str("snmpv3 noAuthNoPriv (discovery)")
            }
            Self::V3NoAuthNoPriv { discovery: false } => f.write_str("snmpv3 noAuthNoPriv"),
            Self::V3AuthNoPriv => f.write_str("snmpv3 authNoPriv (no encryption)"),
            Self::V3PrivWithoutAuth => f.write_str("snmpv3 privacy flag without authentication"),
            Self::V3PrivacyMismatch {
                privacy_flag,
                encrypted,
            } => write!(
                f,
                "snmpv3 privacy flag {privacy_flag} but encrypted pdu {encrypted}"
            ),
        }
    }
}

/// Maximum findings kept per message.
pub const MAX_FINDINGS: usize = 8;

/// Fixed-capacity list of findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Findings {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: usize,
}

impl Findings {
    /// An empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, finding: Finding) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Number of findings kept.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no findings.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (0 with the current rule set, which emits at
    /// most five findings per message).
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Iterates over the findings in evaluation order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().filter_map(Option::as_ref)
    }

    /// Whether a finding with `code` is present.
    #[must_use]
    pub fn contains_code(&self, code: &str) -> bool {
        self.iter().any(|finding| finding.code() == code)
    }

    /// Highest severity, if any finding is present.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl Default for Findings {
    fn default() -> Self {
        Self::new()
    }
}

/// Evaluates a parsed message against `policy`.
#[must_use]
pub fn evaluate(message: &Message<'_>, policy: &Policy) -> Findings {
    let mut findings = Findings::new();
    let version = message.version();
    match version {
        Version::V1 | Version::V2c => {
            findings.push(Finding::CommunityAuthentication(version));
            if message
                .community()
                .is_some_and(|community| community.matches_known_default())
            {
                findings.push(Finding::KnownDefaultCommunity);
            }
        }
        Version::V3 => {
            if let Some(v3) = message.v3() {
                let flags = v3.flags();
                match flags.security_level() {
                    SecurityLevel::NoAuthNoPriv => {
                        let discovery = v3.usm().is_some_and(|usm| usm.is_discovery());
                        findings.push(Finding::V3NoAuthNoPriv { discovery });
                    }
                    SecurityLevel::AuthNoPriv => findings.push(Finding::V3AuthNoPriv),
                    SecurityLevel::PrivWithoutAuth => findings.push(Finding::V3PrivWithoutAuth),
                    SecurityLevel::AuthPriv => {}
                }
                let encrypted = matches!(v3.scoped_pdu(), ScopedPduInfo::Encrypted { .. });
                if flags.privacy() != encrypted {
                    findings.push(Finding::V3PrivacyMismatch {
                        privacy_flag: flags.privacy(),
                        encrypted,
                    });
                }
            }
        }
        Version::Unknown(value) => findings.push(Finding::UnknownVersion(value)),
    }

    if let Some(pdu) = message.pdu() {
        let pdu_type = pdu.pdu_type();
        if !pdu_type.is_defined_for(version) {
            findings.push(Finding::PduNotValidForVersion {
                version,
                pdu: pdu_type,
            });
        }
        if pdu_type == PduType::SetRequest {
            findings.push(Finding::SetRequest);
        }
        match pdu.fields() {
            PduFields::Standard {
                error_status,
                error_index,
                ..
            } => {
                if policy.report_error_status && error_status != ErrorStatus::NoError {
                    findings.push(Finding::ErrorStatus {
                        status: error_status,
                        index: error_index,
                    });
                }
            }
            PduFields::Bulk {
                max_repetitions, ..
            } => {
                if max_repetitions > policy.max_bulk_repetitions {
                    findings.push(Finding::BulkRepetitionsAboveLimit {
                        max_repetitions,
                        limit: policy.max_bulk_repetitions,
                    });
                }
            }
            PduFields::TrapV1 { .. } | PduFields::Unknown { .. } => {}
        }
    }
    findings
}

/// Parses `bytes` and evaluates the result; a parse error becomes
/// [`Finding::Malformed`].
#[must_use]
pub fn assess(bytes: &[u8], options: &ParseOptions<'_>, policy: &Policy) -> Findings {
    match Message::parse(bytes, options) {
        Ok(message) => evaluate(&message, policy),
        Err(error) => {
            let mut findings = Findings::new();
            findings.push(Finding::Malformed(error));
            findings
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_capacity_and_drop_count() {
        let mut findings = Findings::new();
        for _ in 0..MAX_FINDINGS {
            findings.push(Finding::SetRequest);
        }
        assert_eq!(findings.len(), MAX_FINDINGS);
        assert_eq!(findings.dropped(), 0);
        findings.push(Finding::SetRequest);
        assert_eq!(findings.len(), MAX_FINDINGS);
        assert_eq!(findings.dropped(), 1);
        assert_eq!(findings.iter().count(), MAX_FINDINGS);
    }

    #[test]
    fn severity_order_and_max() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Medium < Severity::High);
        let mut findings = Findings::new();
        assert_eq!(findings.max_severity(), None);
        findings.push(Finding::V3AuthNoPriv);
        findings.push(Finding::KnownDefaultCommunity);
        assert_eq!(findings.max_severity(), Some(Severity::High));
        assert!(findings.contains_code("snmp.known_default_community"));
        assert!(!findings.contains_code("snmp.set_request"));
    }

    #[test]
    fn discovery_is_informational() {
        assert_eq!(
            Finding::V3NoAuthNoPriv { discovery: true }.severity(),
            Severity::Info
        );
        assert_eq!(
            Finding::V3NoAuthNoPriv { discovery: false }.severity(),
            Severity::Medium
        );
    }

    #[test]
    fn display_and_codes() {
        let all = [
            Finding::Malformed(Error::Truncated),
            Finding::UnknownVersion(2),
            Finding::CommunityAuthentication(Version::V2c),
            Finding::KnownDefaultCommunity,
            Finding::PduNotValidForVersion {
                version: Version::V1,
                pdu: PduType::GetBulkRequest,
            },
            Finding::SetRequest,
            Finding::ErrorStatus {
                status: ErrorStatus::NoSuchName,
                index: 1,
            },
            Finding::BulkRepetitionsAboveLimit {
                max_repetitions: 1000,
                limit: 50,
            },
            Finding::V3NoAuthNoPriv { discovery: false },
            Finding::V3AuthNoPriv,
            Finding::V3PrivWithoutAuth,
            Finding::V3PrivacyMismatch {
                privacy_flag: true,
                encrypted: false,
            },
        ];
        for finding in all {
            assert!(!std::format!("{finding}").is_empty());
            assert!(finding.code().starts_with("snmp."));
        }
    }
}
