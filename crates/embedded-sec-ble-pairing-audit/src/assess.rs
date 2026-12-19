//! Policy assessment of a [`PairingSummary`] into typed findings.

use core::fmt;

use crate::model::{is_valid_key_size, AssociationModel, PairingMethod, SecurityLevel, MAX_KEY_SIZE};
use crate::pdu::{BondingFlags, FailureReason, IoCapability, OobDataFlag, PairingFeatures};
use crate::session::{Anomaly, Outcome, PairingSummary, Role};
use crate::Policy;

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Minor weakness, protocol oddity or reserved value.
    Low,
    /// Weakness documented by the specification or a policy requirement not
    /// met.
    Medium,
    /// Negotiated security below the policy's minimum level.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Field that carried a reserved value. `Role` names the sender of the
/// Pairing Request (initiator) or Pairing Response (responder).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReservedField {
    /// IO Capability ≥ 0x05.
    IoCapability(Role),
    /// OOB data flag ≥ 0x02.
    OobDataFlag(Role),
    /// Bonding_Flags 0b10 or 0b11.
    BondingFlags(Role),
    /// AuthReq bits 7..6.
    AuthReqBits(Role),
    /// Initiator Key Distribution bits 7..4.
    InitiatorKeyDistributionBits(Role),
    /// Responder Key Distribution bits 7..4.
    ResponderKeyDistributionBits(Role),
    /// Security Request Bonding_Flags 0b10 or 0b11.
    SecurityRequestBondingFlags,
    /// Security Request AuthReq bits 7..6.
    SecurityRequestAuthReqBits,
    /// Pairing Failed reason 0x00 or ≥ 0x10.
    FailureReason,
    /// Keypress notification type ≥ 5.
    KeypressType,
}

impl fmt::Display for ReservedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IoCapability(r) => write!(f, "{r} IO Capability"),
            Self::OobDataFlag(r) => write!(f, "{r} OOB data flag"),
            Self::BondingFlags(r) => write!(f, "{r} Bonding_Flags"),
            Self::AuthReqBits(r) => write!(f, "{r} AuthReq reserved bits"),
            Self::InitiatorKeyDistributionBits(r) => {
                write!(f, "{r} Initiator Key Distribution reserved bits")
            }
            Self::ResponderKeyDistributionBits(r) => {
                write!(f, "{r} Responder Key Distribution reserved bits")
            }
            Self::SecurityRequestBondingFlags => f.write_str("Security Request Bonding_Flags"),
            Self::SecurityRequestAuthReqBits => f.write_str("Security Request AuthReq reserved bits"),
            Self::FailureReason => f.write_str("Pairing Failed reason"),
            Self::KeypressType => f.write_str("Keypress Notification type"),
        }
    }
}

/// What a finding reports. Each kind has a stable [`FindingKind::code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// `SMP-NO-PAIRING`: no Pairing Request or Pairing Failed observed.
    NoPairingObserved,
    /// `SMP-INCOMPLETE`: Pairing Request without Pairing Response; nothing
    /// can be derived.
    FeatureExchangeIncomplete,
    /// `SMP-PAIRING-FAILED`: Pairing Failed in the latest attempt.
    PairingFailed {
        /// Reason code.
        reason: FailureReason,
        /// Sender of Pairing Failed.
        sent_by: Role,
    },
    /// `SMP-LEGACY-PAIRING`: LE legacy pairing; none of its methods protect
    /// against a passive eavesdropper during pairing (Core Vol 3 Part H
    /// §2.3.1).
    LegacyPairing,
    /// `SMP-JUST-WORKS`: Just Works; no MITM protection (§2.3.5.2,
    /// §2.3.5.6.2).
    JustWorks,
    /// `SMP-MITM-NOT-ACHIEVABLE`: MITM requested but the IO capabilities only
    /// allow Just Works, and pairing was not failed with "Authentication
    /// Requirements" (§2.3.5.1).
    MitmNotAchievable,
    /// `SMP-ASSOCIATION-UNDETERMINED`: a reserved IO capability prevents the
    /// Table 2.8 mapping.
    AssociationUndetermined,
    /// `SMP-OOB-LEGACY`: Out of Band with LE legacy pairing.
    OobWithLegacyPairing,
    /// `SMP-OOB-UNVERIFIED`: Out of Band used; authenticated only if the OOB
    /// channel resists eavesdropping, which the policy does not assume.
    OobChannelUnverified,
    /// `SMP-KEY-SIZE-INVALID`: a Maximum Encryption Key Size outside 7..=16.
    KeySizeInvalid {
        /// Pairing Request value.
        initiator: u8,
        /// Pairing Response value.
        responder: u8,
    },
    /// `SMP-KEY-SIZE-REDUCED`: negotiated key size below 16 octets.
    KeySizeReduced {
        /// Effective key size in octets.
        size: u8,
        /// Policy minimum.
        required: u8,
    },
    /// `SMP-NO-BONDING`: at least one side did not request bonding.
    NoBonding,
    /// `SMP-KEYPRESS`: keypress notifications negotiated or observed.
    KeypressNotifications {
        /// Notifications seen in the latest attempt.
        observed: u16,
    },
    /// `SMP-CTKD`: cross-transport key derivation negotiated; the LE pairing
    /// also yields a BR/EDR link key.
    CrossTransportKeyDerivation {
        /// h7-based derivation (both CT2).
        h7: bool,
    },
    /// `SMP-KEYDIST-EXCEEDS-REQUEST`: Pairing Response sets a key distribution
    /// bit the Pairing Request did not (§3.6.1 forbids this).
    KeyDistributionExceedsRequest,
    /// `SMP-KEYDIST-UNDECLARED`: a key distribution PDU kind was sent that the
    /// negotiation did not include.
    UndeclaredKeyDistribution {
        /// Sender of the undeclared key PDUs.
        sender: Role,
    },
    /// `SMP-SECREQ-IGNORED`: Security Request not followed by pairing.
    SecurityRequestIgnored,
    /// `SMP-SECREQ-NOT-MET`: Pairing Request after a Security Request lacks a
    /// requested property (§2.4.6).
    SecurityRequestNotMet,
    /// `SMP-RESERVED-VALUE`: reserved code point or bits.
    ReservedValue {
        /// Field.
        field: ReservedField,
        /// Raw value (or the set reserved bits).
        value: u8,
    },
    /// `SMP-PROTOCOL-ANOMALY`: sequencing anomaly.
    ProtocolAnomaly(Anomaly),
    /// `SMP-LEVEL-BELOW-POLICY`: negotiated level below the policy minimum.
    SecurityLevelBelowPolicy {
        /// Level the negotiated pairing provides.
        achieved: SecurityLevel,
        /// Policy minimum.
        required: SecurityLevel,
    },
}

impl FindingKind {
    /// Stable identifier, suitable for suppression lists and reports.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoPairingObserved => "SMP-NO-PAIRING",
            Self::FeatureExchangeIncomplete => "SMP-INCOMPLETE",
            Self::PairingFailed { .. } => "SMP-PAIRING-FAILED",
            Self::LegacyPairing => "SMP-LEGACY-PAIRING",
            Self::JustWorks => "SMP-JUST-WORKS",
            Self::MitmNotAchievable => "SMP-MITM-NOT-ACHIEVABLE",
            Self::AssociationUndetermined => "SMP-ASSOCIATION-UNDETERMINED",
            Self::OobWithLegacyPairing => "SMP-OOB-LEGACY",
            Self::OobChannelUnverified => "SMP-OOB-UNVERIFIED",
            Self::KeySizeInvalid { .. } => "SMP-KEY-SIZE-INVALID",
            Self::KeySizeReduced { .. } => "SMP-KEY-SIZE-REDUCED",
            Self::NoBonding => "SMP-NO-BONDING",
            Self::KeypressNotifications { .. } => "SMP-KEYPRESS",
            Self::CrossTransportKeyDerivation { .. } => "SMP-CTKD",
            Self::KeyDistributionExceedsRequest => "SMP-KEYDIST-EXCEEDS-REQUEST",
            Self::UndeclaredKeyDistribution { .. } => "SMP-KEYDIST-UNDECLARED",
            Self::SecurityRequestIgnored => "SMP-SECREQ-IGNORED",
            Self::SecurityRequestNotMet => "SMP-SECREQ-NOT-MET",
            Self::ReservedValue { .. } => "SMP-RESERVED-VALUE",
            Self::ProtocolAnomaly(_) => "SMP-PROTOCOL-ANOMALY",
            Self::SecurityLevelBelowPolicy { .. } => "SMP-LEVEL-BELOW-POLICY",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPairingObserved => f.write_str("no pairing procedure observed"),
            Self::FeatureExchangeIncomplete => {
                f.write_str("pairing feature exchange incomplete (no Pairing Response)")
            }
            Self::PairingFailed { reason, sent_by } => {
                write!(f, "pairing failed: {reason} (sent by {sent_by})")
            }
            Self::LegacyPairing => f.write_str(
                "LE legacy pairing: no protection against passive eavesdropping during pairing",
            ),
            Self::JustWorks => f.write_str("Just Works association: no MITM protection"),
            Self::MitmNotAchievable => {
                f.write_str("MITM protection requested but IO capabilities only allow Just Works")
            }
            Self::AssociationUndetermined => {
                f.write_str("association model undetermined (reserved IO capability)")
            }
            Self::OobWithLegacyPairing => {
                f.write_str("Out of Band with LE legacy pairing: security rests on the OOB channel")
            }
            Self::OobChannelUnverified => {
                f.write_str("Out of Band used; treated as unauthenticated (OOB channel not vouched for)")
            }
            Self::KeySizeInvalid {
                initiator,
                responder,
            } => write!(
                f,
                "maximum encryption key size outside 7..=16 (initiator {initiator}, responder {responder})"
            ),
            Self::KeySizeReduced { size, required } => write!(
                f,
                "encryption key size {size} octets below 16 (policy minimum {required})"
            ),
            Self::NoBonding => f.write_str("no bonding: keys are not stored for reconnection"),
            Self::KeypressNotifications { observed } => write!(
                f,
                "keypress notifications in use ({observed} observed); they reveal passkey entry progress"
            ),
            Self::CrossTransportKeyDerivation { h7 } => write!(
                f,
                "cross-transport key derivation negotiated ({})",
                if *h7 { "h7" } else { "h6 only" }
            ),
            Self::KeyDistributionExceedsRequest => {
                f.write_str("Pairing Response key distribution exceeds Pairing Request")
            }
            Self::UndeclaredKeyDistribution { sender } => {
                write!(f, "{sender} distributed a key kind that was not negotiated")
            }
            Self::SecurityRequestIgnored => {
                f.write_str("Security Request not followed by pairing")
            }
            Self::SecurityRequestNotMet => {
                f.write_str("Pairing Request does not meet the Security Request properties")
            }
            Self::ReservedValue { field, value } => {
                write!(f, "reserved value 0x{value:02X} in {field}")
            }
            Self::ProtocolAnomaly(a) => write!(f, "protocol anomaly: {a}"),
            Self::SecurityLevelBelowPolicy { achieved, required } => write!(
                f,
                "negotiated level {} below policy minimum level {}",
                achieved.number(),
                required.number()
            ),
        }
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    const PLACEHOLDER: Self = Self {
        severity: Severity::Info,
        kind: FindingKind::NoPairingObserved,
    };

    /// Stable code of the kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.kind.code(), self.kind)
    }
}

/// Fixed-capacity findings buffer. Findings beyond `N` are counted in
/// [`Findings::dropped`].
#[derive(Clone)]
pub struct Findings<const N: usize> {
    items: [Finding; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [Finding::PLACEHOLDER; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Recorded findings in emission order.
    #[must_use]
    pub fn as_slice(&self) -> &[Finding] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Number of recorded findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// `true` if a recorded finding has this kind.
    #[must_use]
    pub fn contains(&self, kind: &FindingKind) -> bool {
        self.as_slice().iter().any(|f| f.kind == *kind)
    }

    /// First recorded finding with this stable code.
    #[must_use]
    pub fn find_code(&self, code: &str) -> Option<&Finding> {
        self.as_slice().iter().find(|f| f.kind.code() == code)
    }

    /// Removes all findings and resets the dropped counter.
    pub fn clear(&mut self) {
        self.len = 0;
        self.dropped = 0;
    }

    fn push(&mut self, finding: Finding) -> bool {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = finding;
            self.len += 1;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for Findings<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Findings")
            .field("items", &self.as_slice())
            .field("dropped", &self.dropped)
            .finish()
    }
}

/// Result of one [`assess`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Assessment {
    /// Level the negotiated pairing provides if it completes (`None` if
    /// failed, incomplete or invalid).
    pub security_level: Option<SecurityLevel>,
    /// MITM protection achieved under the policy's OOB assumption.
    pub mitm_protection: bool,
    /// Findings emitted by this call (recorded + dropped).
    pub emitted: usize,
    /// Findings from this call that did not fit.
    pub dropped: usize,
    /// Highest severity emitted, including dropped findings.
    pub max_severity: Option<Severity>,
}

struct Sink<'f, const N: usize> {
    out: &'f mut Findings<N>,
    emitted: usize,
    dropped: usize,
    max: Option<Severity>,
}

impl<const N: usize> Sink<'_, N> {
    fn emit(&mut self, severity: Severity, kind: FindingKind) {
        self.emitted = self.emitted.saturating_add(1);
        self.max = Some(match self.max {
            Some(m) if m >= severity => m,
            _ => severity,
        });
        if !self.out.push(Finding { severity, kind }) {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    fn reserved(&mut self, field: ReservedField, value: u8) {
        self.emit(Severity::Low, FindingKind::ReservedValue { field, value });
    }
}

const fn failure_severity(reason: FailureReason) -> Severity {
    match reason {
        FailureReason::ConfirmValueFailed
        | FailureReason::DhKeyCheckFailed
        | FailureReason::NumericComparisonFailed
        | FailureReason::RepeatedAttempts
        | FailureReason::KeyRejected => Severity::Low,
        _ => Severity::Info,
    }
}

fn reserved_in_features<const N: usize>(sink: &mut Sink<'_, N>, features: &PairingFeatures, role: Role) {
    if let IoCapability::Reserved(v) = features.io_capability {
        sink.reserved(ReservedField::IoCapability(role), v);
    }
    if let OobDataFlag::Reserved(v) = features.oob {
        sink.reserved(ReservedField::OobDataFlag(role), v);
    }
    if let BondingFlags::Reserved(v) = features.auth_req.bonding_flags() {
        sink.reserved(ReservedField::BondingFlags(role), v);
    }
    let bits = features.auth_req.reserved_bits();
    if bits != 0 {
        sink.reserved(ReservedField::AuthReqBits(role), bits);
    }
    let bits = features.initiator_keys.reserved_bits();
    if bits != 0 {
        sink.reserved(ReservedField::InitiatorKeyDistributionBits(role), bits);
    }
    let bits = features.responder_keys.reserved_bits();
    if bits != 0 {
        sink.reserved(ReservedField::ResponderKeyDistributionBits(role), bits);
    }
}

/// Evaluates `summary` against `policy`, appending findings to `out` in a
/// fixed order (outcome, method, association, key size, bonding, keypress,
/// CTKD, key distribution, Security Request, reserved values, anomalies,
/// level). Existing content of `out` is kept. Infallible; O(1) work.
pub fn assess<const N: usize>(
    summary: &PairingSummary,
    policy: &Policy,
    out: &mut Findings<N>,
) -> Assessment {
    let mut sink = Sink {
        out,
        emitted: 0,
        dropped: 0,
        max: None,
    };

    // Outcome.
    match summary.outcome {
        Outcome::NoPairingObserved => sink.emit(Severity::Info, FindingKind::NoPairingObserved),
        Outcome::FeatureExchangeIncomplete => {
            sink.emit(Severity::Info, FindingKind::FeatureExchangeIncomplete);
        }
        Outcome::Failed(failure) => sink.emit(
            failure_severity(failure.reason),
            FindingKind::PairingFailed {
                reason: failure.reason,
                sent_by: failure.sent_by,
            },
        ),
        Outcome::Negotiated => {}
    }

    // Negotiated parameters (reported even if the attempt later failed: they
    // describe what the devices were willing to accept).
    if let (Some(req), Some(rsp)) = (summary.request, summary.response) {
        let method = summary.method;
        if method == Some(PairingMethod::LegacyPairing) {
            sink.emit(Severity::Medium, FindingKind::LegacyPairing);
        }

        match summary.association {
            Some(AssociationModel::JustWorks) => {
                let sev = if policy.allow_just_works {
                    Severity::Info
                } else {
                    Severity::Medium
                };
                sink.emit(sev, FindingKind::JustWorks);
                if summary.mitm_requested && summary.outcome == Outcome::Negotiated {
                    sink.emit(Severity::Medium, FindingKind::MitmNotAchievable);
                }
            }
            Some(AssociationModel::OutOfBand) => {
                if method == Some(PairingMethod::LegacyPairing) {
                    sink.emit(Severity::Low, FindingKind::OobWithLegacyPairing);
                }
                if !policy.assume_oob_authenticated {
                    sink.emit(Severity::Info, FindingKind::OobChannelUnverified);
                }
            }
            Some(AssociationModel::PasskeyEntry(_) | AssociationModel::NumericComparison) => {}
            None => sink.emit(Severity::Low, FindingKind::AssociationUndetermined),
        }

        if !is_valid_key_size(req.max_key_size) || !is_valid_key_size(rsp.max_key_size) {
            sink.emit(
                Severity::Medium,
                FindingKind::KeySizeInvalid {
                    initiator: req.max_key_size,
                    responder: rsp.max_key_size,
                },
            );
        }
        if let Some(size) = summary.effective_key_size {
            if is_valid_key_size(size) && size < MAX_KEY_SIZE {
                let sev = if size < policy.minimum_key_size {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                sink.emit(
                    sev,
                    FindingKind::KeySizeReduced {
                        size,
                        required: policy.minimum_key_size,
                    },
                );
            }
        }

        if !summary.bonding {
            let sev = if policy.require_bonding {
                Severity::Medium
            } else {
                Severity::Info
            };
            sink.emit(sev, FindingKind::NoBonding);
        }

        if summary.keypress_negotiated || summary.keypress_notifications > 0 {
            sink.emit(
                Severity::Info,
                FindingKind::KeypressNotifications {
                    observed: summary.keypress_notifications,
                },
            );
        }

        if let Some(ctkd) = summary.ctkd {
            sink.emit(
                Severity::Info,
                FindingKind::CrossTransportKeyDerivation { h7: ctkd.h7 },
            );
        }

        if !rsp.initiator_keys.difference(req.initiator_keys).is_empty()
            || !rsp.responder_keys.difference(req.responder_keys).is_empty()
        {
            sink.emit(Severity::Low, FindingKind::KeyDistributionExceedsRequest);
        }
    } else if summary.keypress_notifications > 0 {
        sink.emit(
            Severity::Info,
            FindingKind::KeypressNotifications {
                observed: summary.keypress_notifications,
            },
        );
    }

    if !summary
        .observed_initiator_keys
        .difference(summary.negotiated_initiator_keys)
        .is_empty()
    {
        sink.emit(
            Severity::Low,
            FindingKind::UndeclaredKeyDistribution {
                sender: Role::Initiator,
            },
        );
    }
    if !summary
        .observed_responder_keys
        .difference(summary.negotiated_responder_keys)
        .is_empty()
    {
        sink.emit(
            Severity::Low,
            FindingKind::UndeclaredKeyDistribution {
                sender: Role::Responder,
            },
        );
    }

    if summary.security_request_ignored {
        sink.emit(Severity::Info, FindingKind::SecurityRequestIgnored);
    }
    if summary.security_request_unmet {
        sink.emit(Severity::Low, FindingKind::SecurityRequestNotMet);
    }

    // Reserved values.
    if let Some(req) = summary.request {
        reserved_in_features(&mut sink, &req, Role::Initiator);
    }
    if let Some(rsp) = summary.response {
        reserved_in_features(&mut sink, &rsp, Role::Responder);
    }
    if let Some(sr) = summary.security_request {
        if let BondingFlags::Reserved(v) = sr.bonding_flags() {
            sink.reserved(ReservedField::SecurityRequestBondingFlags, v);
        }
        if sr.reserved_bits() != 0 {
            sink.reserved(ReservedField::SecurityRequestAuthReqBits, sr.reserved_bits());
        }
    }
    if let Outcome::Failed(failure) = summary.outcome {
        if let FailureReason::Reserved(v) = failure.reason {
            sink.reserved(ReservedField::FailureReason, v);
        }
    }
    if let Some(v) = summary.reserved_keypress {
        sink.reserved(ReservedField::KeypressType, v);
    }

    for anomaly in summary.anomalies.iter() {
        sink.emit(Severity::Low, FindingKind::ProtocolAnomaly(anomaly));
    }

    let security_level = summary.security_level(policy.assume_oob_authenticated);
    if let Some(achieved) = security_level {
        if achieved < policy.minimum_level {
            sink.emit(
                Severity::High,
                FindingKind::SecurityLevelBelowPolicy {
                    achieved,
                    required: policy.minimum_level,
                },
            );
        }
    }

    Assessment {
        security_level,
        mitm_protection: summary.mitm_protection(policy.assume_oob_authenticated),
        emitted: sink.emitted,
        dropped: sink.dropped,
        max_severity: sink.max,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::{AuthReq, KeyDistribution, SmpPdu};
    use crate::session::{Direction, PairingSession};
    use std::format;

    const I2R: Direction = Direction::InitiatorToResponder;
    const R2I: Direction = Direction::ResponderToInitiator;

    fn feat(io: IoCapability, auth: u8, key: u8) -> PairingFeatures {
        PairingFeatures {
            io_capability: io,
            oob: OobDataFlag::NotPresent,
            auth_req: AuthReq::from_bits(auth),
            max_key_size: key,
            initiator_keys: KeyDistribution::from_bits(0x03),
            responder_keys: KeyDistribution::from_bits(0x03),
        }
    }

    fn summarize(req: PairingFeatures, rsp: PairingFeatures) -> PairingSummary {
        let mut s = PairingSession::new();
        s.feed(I2R, &SmpPdu::PairingRequest(req));
        s.feed(R2I, &SmpPdu::PairingResponse(rsp));
        s.summary()
    }

    #[test]
    fn strong_pairing_has_no_findings() {
        // Bonding|MITM|SC = 0x0D, DisplayYesNo both -> SC Numeric Comparison.
        let s = summarize(
            feat(IoCapability::DisplayYesNo, 0x0D, 16),
            feat(IoCapability::DisplayYesNo, 0x0D, 16),
        );
        let mut f = Findings::<8>::new();
        let a = assess(&s, &Policy::new(), &mut f);
        assert!(f.is_empty(), "{f:?}");
        assert_eq!(a.security_level, Some(SecurityLevel::Level4));
        assert!(a.mitm_protection);
        assert_eq!(a.max_severity, None);
    }

    #[test]
    fn legacy_just_works() {
        // Bonding only (0x01), NoInputNoOutput both, legacy.
        let s = summarize(
            feat(IoCapability::NoInputNoOutput, 0x01, 16),
            feat(IoCapability::NoInputNoOutput, 0x01, 16),
        );
        let mut f = Findings::<8>::new();
        let a = assess(&s, &Policy::new(), &mut f);
        let codes: std::vec::Vec<&str> = f.as_slice().iter().map(Finding::code).collect();
        assert_eq!(
            codes,
            ["SMP-LEGACY-PAIRING", "SMP-JUST-WORKS", "SMP-LEVEL-BELOW-POLICY"]
        );
        assert_eq!(a.security_level, Some(SecurityLevel::Level2));
        assert_eq!(a.max_severity, Some(Severity::High));
        assert!(!a.mitm_protection);
    }

    #[test]
    fn just_works_allowed_is_info() {
        let s = summarize(
            feat(IoCapability::NoInputNoOutput, 0x09, 16),
            feat(IoCapability::NoInputNoOutput, 0x09, 16),
        );
        let policy = Policy::new()
            .with_allow_just_works(true)
            .with_minimum_level(SecurityLevel::Level2);
        let mut f = Findings::<8>::new();
        let a = assess(&s, &policy, &mut f);
        assert_eq!(f.len(), 1);
        assert_eq!(f.as_slice()[0].severity, Severity::Info);
        assert_eq!(a.max_severity, Some(Severity::Info));
    }

    #[test]
    fn mitm_not_achievable() {
        // Initiator requests MITM (0x0D), responder NoInputNoOutput.
        let s = summarize(
            feat(IoCapability::KeyboardDisplay, 0x0D, 16),
            feat(IoCapability::NoInputNoOutput, 0x09, 16),
        );
        let mut f = Findings::<8>::new();
        assess(&s, &Policy::new(), &mut f);
        assert!(f.contains(&FindingKind::JustWorks));
        assert!(f.contains(&FindingKind::MitmNotAchievable));
    }

    #[test]
    fn key_size_findings() {
        let mut f = Findings::<8>::new();
        let s = summarize(
            feat(IoCapability::DisplayYesNo, 0x0D, 6),
            feat(IoCapability::DisplayYesNo, 0x0D, 16),
        );
        let a = assess(&s, &Policy::new(), &mut f);
        assert!(f.contains(&FindingKind::KeySizeInvalid {
            initiator: 6,
            responder: 16
        }));
        assert_eq!(a.security_level, None);

        f.clear();
        let s = summarize(
            feat(IoCapability::DisplayYesNo, 0x0D, 7),
            feat(IoCapability::DisplayYesNo, 0x0D, 16),
        );
        let a = assess(&s, &Policy::new(), &mut f);
        assert_eq!(f.find_code("SMP-KEY-SIZE-REDUCED").map(|x| x.severity), Some(Severity::Medium));
        assert_eq!(a.security_level, Some(SecurityLevel::Level3));
    }

    #[test]
    fn capacity_zero_counts_dropped() {
        let s = PairingSession::new().summary();
        let mut f = Findings::<0>::new();
        let a = assess(&s, &Policy::new(), &mut f);
        assert_eq!(a.emitted, 1);
        assert_eq!(a.dropped, 1);
        assert_eq!(f.dropped(), 1);
        assert!(f.is_empty());
    }

    #[test]
    fn display_format() {
        let fnd = Finding {
            severity: Severity::Medium,
            kind: FindingKind::JustWorks,
        };
        assert_eq!(
            format!("{fnd}"),
            "[medium] SMP-JUST-WORKS: Just Works association: no MITM protection"
        );
    }
}
