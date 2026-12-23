//! Findings on a [`Summary`].

use core::fmt;

use crate::pdu::{Capabilities, Start};
use crate::protection::{Protection, UnknownReason, Weakness};
use crate::session::{Anomaly, Comparison, ExchangedValue, Outcome, Role, Step, Summary};
use crate::value::{
    Algorithm, AuthMethod, EntropyEstimate, FailureReason, InputAction, OutputAction,
    PublicKeyChoice,
};
use crate::{OobSource, Policy};

/// Severity of a finding, from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Something to know or to check.
    Info,
    /// Oddity, or a choice that could be better.
    Low,
    /// Weakness, broken rule, or a question the recording leaves open.
    Medium,
    /// Not protected against an active attacker.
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

/// Field with a prohibited or reserved value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// Capabilities: Number of Elements.
    Elements,
    /// Capabilities: Algorithms.
    Algorithms,
    /// Capabilities: Public Key Type.
    PublicKeyType,
    /// Capabilities: OOB Type.
    OobType,
    /// Capabilities: Output OOB Size.
    OutputOobSize,
    /// Capabilities: Output OOB Action.
    OutputOobAction,
    /// Capabilities: Input OOB Size.
    InputOobSize,
    /// Capabilities: Input OOB Action.
    InputOobAction,
    /// Start: Algorithm.
    Algorithm,
    /// Start: Public Key.
    PublicKey,
    /// Start: Authentication Method.
    AuthenticationMethod,
    /// Start: Authentication Action.
    AuthenticationAction,
    /// Start: Authentication Size.
    AuthenticationSize,
    /// Failed: Error Code.
    ErrorCode,
    /// Beacon: OOB Information.
    OobInformation,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Elements => "Number of Elements",
            Self::Algorithms => "Algorithms",
            Self::PublicKeyType => "Public Key Type",
            Self::OobType => "OOB Type",
            Self::OutputOobSize => "Output OOB Size",
            Self::OutputOobAction => "Output OOB Action",
            Self::InputOobSize => "Input OOB Size",
            Self::InputOobAction => "Input OOB Action",
            Self::Algorithm => "Algorithm",
            Self::PublicKey => "Public Key",
            Self::AuthenticationMethod => "Authentication Method",
            Self::AuthenticationAction => "Authentication Action",
            Self::AuthenticationSize => "Authentication Size",
            Self::ErrorCode => "Error Code",
            Self::OobInformation => "OOB Information",
        })
    }
}

/// Capabilities that contradict themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CapabilityConflict {
    /// No algorithm that v1.1 defines.
    NoKnownAlgorithm,
    /// "Only OOB authenticated" together with the CMAC algorithm (section
    /// 5.4.1.2 forbids it).
    OnlyOobWithOldAlgorithm,
    /// "Only OOB authenticated" without any OOB method (section 5.4.1.2
    /// forbids it).
    OnlyOobWithoutMethod,
    /// Output size without a defined output action.
    OutputSizeWithoutAction,
    /// Input size without a defined input action.
    InputSizeWithoutAction,
}

impl fmt::Display for CapabilityConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoKnownAlgorithm => "no known algorithm",
            Self::OnlyOobWithOldAlgorithm => "only OOB authenticated, but offers the old algorithm",
            Self::OnlyOobWithoutMethod => "only OOB authenticated, but offers no OOB method",
            Self::OutputSizeWithoutAction => "output size without a known output action",
            Self::InputSizeWithoutAction => "input size without a known input action",
        })
    }
}

/// What a finding says. [`FindingKind::code`] gives a stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// `MESH-NOT-PROTECTED`: verdict [`Protection::NotProtected`].
    NotProtected(Weakness),
    /// `MESH-PROTECTION-UNKNOWN`: verdict [`Protection::Unknown`].
    ProtectionUnknown(UnknownReason),
    /// `MESH-DEPENDS-ON-OOB-VALUE`: verdict
    /// [`Protection::DependsOnOobValue`].
    DependsOnOobValue {
        /// Upper bound, if there is one.
        estimate: Option<EntropyEstimate>,
    },
    /// `MESH-DEPENDS-ON-KEY-SOURCE`: verdict
    /// [`Protection::DependsOnKeySource`].
    DependsOnKeySource,
    /// `MESH-IDENTICAL-VALUES`: both sides sent the same value in some
    /// attempt of the session; see [`Weakness::IdenticalValues`].
    IdenticalValues(ExchangedValue),
    /// `MESH-NO-OOB-AUTH`: Start chooses no OOB authentication.
    NoOobAuthentication {
        /// The device offered an OOB method. `None` without Capabilities.
        device_offers_oob: Option<bool>,
    },
    /// `MESH-PUBLIC-KEY-IN-BAND`: the device's public key was not known in
    /// advance.
    PublicKeyInBand {
        /// The device said its key is available out of band. `None` without
        /// Capabilities.
        device_offers_oob: Option<bool>,
    },
    /// `MESH-OLD-ALGORITHM`: Start chooses CMAC-AES128.
    OldAlgorithm,
    /// `MESH-NEW-ALGORITHM-NOT-USED`: Start chooses CMAC-AES128 although the
    /// device offers HMAC-SHA256 (forbidden by section 5.4.2.3).
    NewAlgorithmNotUsed,
    /// `MESH-DEVICE-LACKS-NEW-ALGORITHM`: the device does not offer
    /// HMAC-SHA256, which v1.1 requires.
    DeviceLacksNewAlgorithm,
    /// `MESH-STATIC-OOB`: static OOB value. Not visible: its length, its
    /// origin, and whether other devices have the same.
    StaticOob,
    /// `MESH-SHORT-OOB`: input or output value below the policy minimum.
    ShortOob {
        /// Upper bound.
        estimate: EntropyEstimate,
        /// Policy minimum in bits.
        required_bits: u32,
    },
    /// `MESH-OOB-STRENGTH-UNKNOWN`: input or output value with a size or
    /// action that v1.1 does not define.
    OobStrengthUnknown {
        /// Authentication Size.
        size: u8,
    },
    /// `MESH-WEAKER-OOB-VALUE`: the device offers an input or output value
    /// with more bits than the chosen one.
    WeakerOobValue {
        /// Chosen value.
        chosen: EntropyEstimate,
        /// Strongest value on offer.
        offered: EntropyEstimate,
    },
    /// `MESH-ONLY-OOB-VIOLATED`: the device accepts only OOB authenticated
    /// provisioning, but Start chooses no OOB or CMAC-AES128.
    OnlyOobViolated,
    /// `MESH-NOT-OFFERED`: Start chooses something the Capabilities do not
    /// offer. Not reported for an out-of-band public key if the beacon or a
    /// Records List announces a certificate: section 5.4.2.3 counts a key in
    /// a certificate as available out of band.
    NotOffered(Field),
    /// `MESH-CAPABILITIES-CONFLICT`: Capabilities contradict themselves.
    CapabilitiesConflict(CapabilityConflict),
    /// `MESH-CERTIFICATE-NOT-USED`: beacon or Records List announce a
    /// certificate, but the public key came in band.
    CertificateNotUsed,
    /// `MESH-BEACON-CONFLICT`: certificate-based provisioning without
    /// provisioning records in the OOB information (section 3.10.2).
    BeaconConflict,
    /// `MESH-PUBLIC-KEY-REPEATED`: a side used the public key of its attempt
    /// before. Section 5.4.2.3 asks for a new key pair each time.
    PublicKeyRepeated(Role),
    /// `MESH-PROHIBITED-VALUE`: field with a prohibited value.
    ProhibitedValue {
        /// Field.
        field: Field,
        /// Value.
        value: u16,
    },
    /// `MESH-RESERVED-VALUE`: field with a reserved value, or reserved bits.
    ReservedValue {
        /// Field.
        field: Field,
        /// Value, or only the reserved bits of a bit field.
        value: u16,
    },
    /// `MESH-FAILED`: the latest attempt ended with Failed.
    Failed {
        /// Error code.
        reason: FailureReason,
        /// Sender.
        sender: Role,
    },
    /// `MESH-REPEATED-CONFIRMATION-FAILURE`: several attempts ended where a
    /// wrong OOB value shows. Typing errors and guessing look the same.
    RepeatedConfirmationFailure {
        /// Attempts, whole session.
        count: u32,
    },
    /// `MESH-REPEATED-FAILURE`: several attempts did not complete.
    RepeatedFailure {
        /// Attempts, whole session.
        count: u32,
    },
    /// `MESH-EARLIER-ATTEMPTS`: the session has earlier attempts, whose
    /// choices this assessment does not cover.
    EarlierAttempts {
        /// Earlier attempts.
        count: u32,
        /// Those with Complete.
        completed: u32,
    },
    /// `MESH-EARLIER-NOT-PROTECTED`: earlier attempts with the verdict
    /// [`Protection::NotProtected`]. If one of them completed, an attacker
    /// may have the keys although the latest attempt was better.
    EarlierNotProtected {
        /// Earlier attempts with that verdict.
        count: u32,
        /// Those with Complete.
        completed: u32,
    },
    /// `MESH-STEP-MISSING`: a step is not in the recording.
    StepMissing(Step),
    /// `MESH-SEQUENCE`: anomaly somewhere in the session.
    SequenceAnomaly(Anomaly),
}

impl FindingKind {
    /// Stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotProtected(_) => "MESH-NOT-PROTECTED",
            Self::ProtectionUnknown(_) => "MESH-PROTECTION-UNKNOWN",
            Self::DependsOnOobValue { .. } => "MESH-DEPENDS-ON-OOB-VALUE",
            Self::DependsOnKeySource => "MESH-DEPENDS-ON-KEY-SOURCE",
            Self::IdenticalValues(_) => "MESH-IDENTICAL-VALUES",
            Self::NoOobAuthentication { .. } => "MESH-NO-OOB-AUTH",
            Self::PublicKeyInBand { .. } => "MESH-PUBLIC-KEY-IN-BAND",
            Self::OldAlgorithm => "MESH-OLD-ALGORITHM",
            Self::NewAlgorithmNotUsed => "MESH-NEW-ALGORITHM-NOT-USED",
            Self::DeviceLacksNewAlgorithm => "MESH-DEVICE-LACKS-NEW-ALGORITHM",
            Self::StaticOob => "MESH-STATIC-OOB",
            Self::ShortOob { .. } => "MESH-SHORT-OOB",
            Self::OobStrengthUnknown { .. } => "MESH-OOB-STRENGTH-UNKNOWN",
            Self::WeakerOobValue { .. } => "MESH-WEAKER-OOB-VALUE",
            Self::OnlyOobViolated => "MESH-ONLY-OOB-VIOLATED",
            Self::NotOffered(_) => "MESH-NOT-OFFERED",
            Self::CapabilitiesConflict(_) => "MESH-CAPABILITIES-CONFLICT",
            Self::CertificateNotUsed => "MESH-CERTIFICATE-NOT-USED",
            Self::BeaconConflict => "MESH-BEACON-CONFLICT",
            Self::PublicKeyRepeated(_) => "MESH-PUBLIC-KEY-REPEATED",
            Self::ProhibitedValue { .. } => "MESH-PROHIBITED-VALUE",
            Self::ReservedValue { .. } => "MESH-RESERVED-VALUE",
            Self::Failed { .. } => "MESH-FAILED",
            Self::RepeatedConfirmationFailure { .. } => "MESH-REPEATED-CONFIRMATION-FAILURE",
            Self::RepeatedFailure { .. } => "MESH-REPEATED-FAILURE",
            Self::EarlierAttempts { .. } => "MESH-EARLIER-ATTEMPTS",
            Self::EarlierNotProtected { .. } => "MESH-EARLIER-NOT-PROTECTED",
            Self::StepMissing(_) => "MESH-STEP-MISSING",
            Self::SequenceAnomaly(_) => "MESH-SEQUENCE",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotProtected(weakness) => {
                write!(f, "not protected against an active attacker: {weakness}")
            }
            Self::ProtectionUnknown(reason) => write!(f, "protection unknown: {reason}"),
            Self::DependsOnOobValue { estimate } => {
                let estimate = *estimate;
                write!(f, "protection {}", Protection::DependsOnOobValue { estimate })
            }
            Self::DependsOnKeySource => write!(f, "protection {}", Protection::DependsOnKeySource),
            Self::IdenticalValues(value) => write!(f, "both sides sent the same {value}"),
            Self::NoOobAuthentication { device_offers_oob } => {
                f.write_str("no OOB authentication")?;
                f.write_str(match device_offers_oob {
                    Some(true) => ", although the device offers it",
                    Some(false) => "; the device offers none",
                    None => "; what the device offers is not in the recording",
                })
            }
            Self::PublicKeyInBand { device_offers_oob } => {
                f.write_str("public key of the device sent in band")?;
                f.write_str(match device_offers_oob {
                    Some(true) => ", although it is available out of band",
                    Some(false) => "; the Capabilities name no other way",
                    None => "; what the device offers is not in the recording",
                })
            }
            Self::OldAlgorithm => f.write_str("old algorithm P-256 with CMAC-AES128"),
            Self::NewAlgorithmNotUsed => {
                f.write_str("the device offers HMAC-SHA256, but the provisioner chose CMAC-AES128")
            }
            Self::DeviceLacksNewAlgorithm => {
                f.write_str("the device does not offer the HMAC-SHA256 algorithm")
            }
            Self::StaticOob => f.write_str(
                "static OOB value; its length, its origin and its reuse in other devices are not visible",
            ),
            Self::ShortOob {
                estimate,
                required_bits,
            } => write!(f, "short OOB value: {estimate}, policy asks for {required_bits}"),
            Self::OobStrengthUnknown { size } => write!(
                f,
                "strength of the OOB value unknown: size {size} or its action is not defined in v1.1"
            ),
            Self::WeakerOobValue { chosen, offered } => write!(
                f,
                "the device offers a stronger OOB value: {offered}; chosen: {chosen}"
            ),
            Self::OnlyOobViolated => f.write_str(
                "the device accepts only OOB authenticated provisioning, but Start chose otherwise",
            ),
            Self::NotOffered(field) => {
                write!(f, "Start chose a value of {field} that the device does not offer")
            }
            Self::CapabilitiesConflict(conflict) => write!(f, "Capabilities conflict: {conflict}"),
            Self::CertificateNotUsed => {
                f.write_str("the device announces a certificate, but its public key came in band")
            }
            Self::BeaconConflict => f.write_str(
                "beacon announces certificate-based provisioning without provisioning records",
            ),
            Self::PublicKeyRepeated(role) => {
                write!(f, "the {role} used the public key of an earlier attempt again")
            }
            Self::ProhibitedValue { field, value } => {
                write!(f, "prohibited value 0x{value:02X} in {field}")
            }
            Self::ReservedValue { field, value } => {
                write!(f, "reserved value 0x{value:02X} in {field}")
            }
            Self::Failed { reason, sender } => {
                write!(f, "provisioning failed: {reason} (sent by the {sender})")
            }
            Self::RepeatedConfirmationFailure { count } => write!(
                f,
                "{count} attempts stopped at the confirmation: wrong entry or guessing"
            ),
            Self::RepeatedFailure { count } => write!(f, "{count} attempts did not complete"),
            Self::EarlierAttempts { count, completed } => write!(
                f,
                "{count} earlier attempts ({completed} completed) are not covered by this assessment"
            ),
            Self::EarlierNotProtected { count, completed } => write!(
                f,
                "{count} earlier attempts were not protected ({completed} completed)"
            ),
            Self::StepMissing(step) => write!(f, "not in the recording: {step}"),
            Self::SequenceAnomaly(anomaly) => write!(f, "sequence: {anomaly}"),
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
        kind: FindingKind::ProtectionUnknown(UnknownReason::NoAttempt),
    };

    /// Stable code of the kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.code(), self.kind)
    }
}

/// Buffer for up to `N` findings. More are counted in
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

    /// Findings in the order in which they were emitted.
    #[must_use]
    pub fn as_slice(&self) -> &[Finding] {
        self.items.get(..self.len).unwrap_or_default()
    }

    /// Number of findings in the buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if the buffer holds no finding. Check [`Findings::dropped`] as
    /// well: with `N` = 0 every finding is dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// `true` if the buffer holds a finding of exactly this kind.
    #[must_use]
    pub fn contains(&self, kind: &FindingKind) -> bool {
        self.as_slice().iter().any(|finding| finding.kind == *kind)
    }

    /// First finding with this code.
    #[must_use]
    pub fn find_code(&self, code: &str) -> Option<&Finding> {
        self.as_slice().iter().find(|finding| finding.code() == code)
    }

    /// Empties the buffer and resets the counter.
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
    /// Verdict on the latest attempt.
    pub protection: Protection,
    /// Findings of this call, recorded and dropped.
    pub emitted: usize,
    /// Findings of this call that did not fit.
    pub dropped: usize,
    /// Highest severity of this call, dropped findings included.
    pub max_severity: Severity,
}

struct Sink<'f, const N: usize> {
    findings: &'f mut Findings<N>,
    emitted: usize,
    dropped: usize,
    max_severity: Severity,
}

impl<const N: usize> Sink<'_, N> {
    fn emit(&mut self, severity: Severity, kind: FindingKind) {
        self.emitted += 1;
        self.max_severity = self.max_severity.max(severity);
        if !self.findings.push(Finding { severity, kind }) {
            self.dropped += 1;
        }
    }

    fn prohibited(&mut self, field: Field, value: u8) {
        let value = u16::from(value);
        self.emit(
            Severity::Medium,
            FindingKind::ProhibitedValue { field, value },
        );
    }

    /// Reports `value` unless it is 0, that is, no reserved bit is set.
    fn reserved(&mut self, field: Field, value: u16) {
        if value != 0 {
            self.emit(Severity::Low, FindingKind::ReservedValue { field, value });
        }
    }

    fn not_offered(&mut self, field: Field) {
        self.emit(Severity::Medium, FindingKind::NotOffered(field));
    }

    fn conflict(&mut self, conflict: CapabilityConflict) {
        self.emit(Severity::Low, FindingKind::CapabilitiesConflict(conflict));
    }
}

/// Assesses a session and appends the findings to `findings`.
///
/// The verdict is always the first finding, so there is at least one. The
/// verdict and the findings on Capabilities, Start and missing steps concern
/// the latest attempt. Call this before each new Invite to cover every
/// attempt. `Findings<32>` is enough for ordinary recordings.
pub fn assess<const N: usize>(
    summary: &Summary,
    policy: &Policy,
    findings: &mut Findings<N>,
) -> Assessment {
    let protection = summary.protection();
    let mut sink = Sink {
        findings,
        emitted: 0,
        dropped: 0,
        max_severity: Severity::Info,
    };

    let (severity, verdict) = match protection {
        Protection::NotProtected(weakness) => {
            (Severity::High, FindingKind::NotProtected(weakness))
        }
        Protection::Unknown(reason) => (Severity::Medium, FindingKind::ProtectionUnknown(reason)),
        Protection::DependsOnOobValue { estimate } => {
            (Severity::Info, FindingKind::DependsOnOobValue { estimate })
        }
        Protection::DependsOnKeySource => (Severity::Info, FindingKind::DependsOnKeySource),
    };
    sink.emit(severity, verdict);

    for value in summary.identical_in_session.iter() {
        sink.emit(Severity::High, FindingKind::IdenticalValues(value));
    }
    if let Some(start) = &summary.start {
        assess_start(start, summary, policy, &mut sink);
    }
    if let Some(capabilities) = &summary.capabilities {
        assess_capabilities(capabilities, &mut sink);
        if let Some(start) = &summary.start {
            assess_choice(
                capabilities,
                start,
                announces_certificate(summary),
                &mut sink,
            );
        }
    }
    assess_beacon(summary, &mut sink);
    assess_attempts(summary, policy, &mut sink);
    for step in summary.missing.iter() {
        sink.emit(Severity::Low, FindingKind::StepMissing(step));
    }
    for anomaly in summary.session_anomalies.iter() {
        sink.emit(Severity::Low, FindingKind::SequenceAnomaly(anomaly));
    }

    Assessment {
        protection,
        emitted: sink.emitted,
        dropped: sink.dropped,
        max_severity: sink.max_severity,
    }
}

fn assess_start<const N: usize>(
    start: &Start,
    summary: &Summary,
    policy: &Policy,
    sink: &mut Sink<'_, N>,
) {
    let capabilities = summary.capabilities.as_ref();
    let key_known = start.public_key == PublicKeyChoice::OutOfBand;
    // With an OOB public key no weakness is known for any method (Tables 3.1
    // and 3.2), so a poor value must not count more than none at all.
    let value_severity = if key_known {
        Severity::Low
    } else {
        Severity::Medium
    };

    match start.algorithm {
        Algorithm::CmacAes128 => {
            // With an OOB public key no weakness is known (Table 3.2).
            let severity = if key_known {
                Severity::Medium
            } else {
                Severity::High
            };
            sink.emit(severity, FindingKind::OldAlgorithm);
        }
        Algorithm::HmacSha256 => {}
        Algorithm::Reserved(raw) => sink.reserved(Field::Algorithm, u16::from(raw)),
    }

    match start.public_key {
        PublicKeyChoice::InBand => {
            let device_offers_oob = capabilities.map(|c| c.public_key_types.oob_available());
            let severity = if device_offers_oob == Some(true) {
                Severity::Medium
            } else {
                Severity::Low
            };
            sink.emit(severity, FindingKind::PublicKeyInBand { device_offers_oob });
        }
        PublicKeyChoice::OutOfBand => {}
        PublicKeyChoice::Reserved(raw) => sink.reserved(Field::PublicKey, u16::from(raw)),
    }

    match start.method {
        AuthMethod::NoOob => {
            let device_offers_oob = capabilities.map(Capabilities::offers_oob_authentication);
            let severity = if key_known {
                Severity::Low
            } else {
                Severity::High
            };
            sink.emit(
                severity,
                FindingKind::NoOobAuthentication { device_offers_oob },
            );
        }
        AuthMethod::StaticOob => {
            let severity = if policy.static_oob_vouched {
                Severity::Info
            } else {
                value_severity
            };
            sink.emit(severity, FindingKind::StaticOob);
        }
        AuthMethod::OutputOob => {
            if let OutputAction::Reserved(raw) = OutputAction::from_raw(start.action) {
                sink.reserved(Field::AuthenticationAction, u16::from(raw));
            }
            assess_user_value(start, policy, value_severity, sink);
        }
        AuthMethod::InputOob => {
            if let InputAction::Reserved(raw) = InputAction::from_raw(start.action) {
                sink.reserved(Field::AuthenticationAction, u16::from(raw));
            }
            assess_user_value(start, policy, value_severity, sink);
        }
        AuthMethod::Prohibited(raw) => sink.prohibited(Field::AuthenticationMethod, raw),
    }

    // Section 5.4.1.3 requires zero in both fields here.
    if matches!(start.method, AuthMethod::NoOob | AuthMethod::StaticOob) {
        if start.action != 0 {
            sink.prohibited(Field::AuthenticationAction, start.action);
        }
        if start.size != 0 {
            sink.prohibited(Field::AuthenticationSize, start.size);
        }
    }
}

/// Strength of an input or output OOB value.
fn assess_user_value<const N: usize>(
    start: &Start,
    policy: &Policy,
    severity: Severity,
    sink: &mut Sink<'_, N>,
) {
    match start.size {
        0 => {
            sink.prohibited(Field::AuthenticationSize, 0);
            return;
        }
        1..=8 => {}
        size => sink.reserved(Field::AuthenticationSize, u16::from(size)),
    }
    match start.estimate() {
        Some(estimate) => {
            if estimate.whole_bits() < policy.min_oob_bits {
                sink.emit(
                    severity,
                    FindingKind::ShortOob {
                        estimate,
                        required_bits: policy.min_oob_bits,
                    },
                );
            }
        }
        None => sink.emit(
            severity,
            FindingKind::OobStrengthUnknown { size: start.size },
        ),
    }
}

fn assess_capabilities<const N: usize>(capabilities: &Capabilities, sink: &mut Sink<'_, N>) {
    let c = capabilities;
    let old = c.algorithms.offers(Algorithm::CmacAes128);
    let new = c.algorithms.offers(Algorithm::HmacSha256);

    if !new {
        sink.emit(Severity::Medium, FindingKind::DeviceLacksNewAlgorithm);
        if !old {
            sink.conflict(CapabilityConflict::NoKnownAlgorithm);
        }
    }
    if c.oob_types.only_authenticated() {
        if old {
            sink.conflict(CapabilityConflict::OnlyOobWithOldAlgorithm);
        }
        if !c.offers_oob_authentication() {
            sink.conflict(CapabilityConflict::OnlyOobWithoutMethod);
        }
    }
    let output_known = OutputAction::DEFINED
        .iter()
        .any(|action| c.output_actions.offers(*action));
    if c.output_size != 0 && !output_known {
        sink.conflict(CapabilityConflict::OutputSizeWithoutAction);
    }
    let input_known = InputAction::DEFINED
        .iter()
        .any(|action| c.input_actions.offers(*action));
    if c.input_size != 0 && !input_known {
        sink.conflict(CapabilityConflict::InputSizeWithoutAction);
    }

    if c.elements == 0 {
        sink.prohibited(Field::Elements, 0);
    }
    sink.reserved(Field::Algorithms, c.algorithms.reserved_bits());
    sink.reserved(
        Field::PublicKeyType,
        u16::from(c.public_key_types.reserved_bits()),
    );
    sink.reserved(Field::OobType, u16::from(c.oob_types.reserved_bits()));
    if c.output_size > 8 {
        sink.reserved(Field::OutputOobSize, u16::from(c.output_size));
    }
    sink.reserved(Field::OutputOobAction, c.output_actions.reserved_bits());
    if c.input_size > 8 {
        sink.reserved(Field::InputOobSize, u16::from(c.input_size));
    }
    sink.reserved(Field::InputOobAction, c.input_actions.reserved_bits());
}

/// Compares the choice in Start with the offer in Capabilities. `certificate`:
/// the device announces one, which is another way to offer its public key.
fn assess_choice<const N: usize>(
    offer: &Capabilities,
    start: &Start,
    certificate: bool,
    sink: &mut Sink<'_, N>,
) {
    let old_chosen = start.algorithm == Algorithm::CmacAes128;
    if old_chosen && offer.algorithms.offers(Algorithm::HmacSha256) {
        sink.emit(Severity::Medium, FindingKind::NewAlgorithmNotUsed);
    }
    if offer.oob_types.only_authenticated() && (old_chosen || start.method == AuthMethod::NoOob) {
        sink.emit(Severity::High, FindingKind::OnlyOobViolated);
    }

    if !offer.algorithms.offers(start.algorithm) {
        sink.not_offered(Field::Algorithm);
    }
    if start.public_key == PublicKeyChoice::OutOfBand
        && !offer.public_key_types.oob_available()
        && !certificate
    {
        sink.not_offered(Field::PublicKey);
    }
    let (size, action_offered) = match start.method {
        AuthMethod::StaticOob => {
            if !offer.oob_types.static_available() {
                sink.not_offered(Field::AuthenticationMethod);
            }
            return;
        }
        AuthMethod::OutputOob => (
            offer.output_size,
            offer
                .output_actions
                .offers(OutputAction::from_raw(start.action)),
        ),
        AuthMethod::InputOob => (
            offer.input_size,
            offer
                .input_actions
                .offers(InputAction::from_raw(start.action)),
        ),
        AuthMethod::NoOob | AuthMethod::Prohibited(_) => return,
    };
    if size == 0 {
        sink.not_offered(Field::AuthenticationMethod);
        return;
    }
    if !action_offered {
        sink.not_offered(Field::AuthenticationAction);
    }
    if start.size > size {
        sink.not_offered(Field::AuthenticationSize);
    }
    if let (Some(chosen), Some(offered)) = (start.estimate(), offer.strongest_user_value()) {
        if offered.whole_bits() > chosen.whole_bits() {
            sink.emit(
                Severity::Low,
                FindingKind::WeakerOobValue { chosen, offered },
            );
        }
    }
}

/// A Records List or the beacon announces a certificate.
fn announces_certificate(summary: &Summary) -> bool {
    summary.certificate_listed
        || summary.oob_information.is_some_and(|information| {
            information.contains(OobSource::CertificateBasedProvisioning)
        })
}

fn assess_beacon<const N: usize>(summary: &Summary, sink: &mut Sink<'_, N>) {
    if let Some(information) = summary.oob_information {
        if information.contains(OobSource::CertificateBasedProvisioning)
            && !information.contains(OobSource::ProvisioningRecords)
        {
            sink.emit(Severity::Low, FindingKind::BeaconConflict);
        }
        sink.reserved(Field::OobInformation, information.reserved_bits());
    }
    let in_band = summary
        .start
        .is_some_and(|start| start.public_key == PublicKeyChoice::InBand);
    if in_band && announces_certificate(summary) {
        sink.emit(Severity::Low, FindingKind::CertificateNotUsed);
    }
}

fn assess_attempts<const N: usize>(summary: &Summary, policy: &Policy, sink: &mut Sink<'_, N>) {
    for (role, comparison) in [
        (Role::Provisioner, summary.provisioner_key_repeated),
        (Role::Device, summary.device_key_repeated),
    ] {
        if comparison == Comparison::Identical {
            sink.emit(Severity::Medium, FindingKind::PublicKeyRepeated(role));
        }
    }

    if let Outcome::Failed { reason, sender } = summary.outcome {
        let severity = match reason {
            FailureReason::ConfirmationFailed | FailureReason::DecryptionFailed => Severity::Low,
            _ => Severity::Info,
        };
        sink.emit(severity, FindingKind::Failed { reason, sender });
        match reason {
            FailureReason::Prohibited => sink.prohibited(Field::ErrorCode, 0),
            FailureReason::Reserved(raw) => sink.reserved(Field::ErrorCode, u16::from(raw)),
            _ => {}
        }
    }

    let threshold = policy.repeat_threshold.max(1);
    let count = summary
        .confirmation_failures
        .saturating_add(summary.stopped_after_device_random);
    if count >= threshold {
        sink.emit(
            Severity::Medium,
            FindingKind::RepeatedConfirmationFailure { count },
        );
    }
    let count = summary
        .failed_attempts
        .saturating_add(summary.abandoned_attempts);
    if count >= threshold {
        sink.emit(Severity::Low, FindingKind::RepeatedFailure { count });
    }

    let count = summary.attempts.saturating_sub(1);
    if count > 0 {
        let completed = summary
            .completed_attempts
            .saturating_sub(u32::from(summary.outcome == Outcome::Completed));
        let severity = if completed > 0 {
            Severity::Low
        } else {
            Severity::Info
        };
        sink.emit(severity, FindingKind::EarlierAttempts { count, completed });
    }

    let count = summary.unprotected_attempts;
    if count > 0 {
        let completed = summary.unprotected_completed_attempts;
        let severity = if completed > 0 {
            Severity::High
        } else {
            Severity::Low
        };
        sink.emit(
            severity,
            FindingKind::EarlierNotProtected { count, completed },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProvisioningSession;
    use std::string::ToString;

    #[test]
    fn empty_session_is_not_silent() {
        let mut findings = Findings::<4>::new();
        let result = assess(
            &ProvisioningSession::new().summary(),
            &Policy::new(),
            &mut findings,
        );
        assert_eq!(result.emitted, 1);
        assert_eq!(result.max_severity, Severity::Medium);
        assert_eq!(
            findings.as_slice()[0].to_string(),
            "[medium] MESH-PROTECTION-UNKNOWN: protection unknown: no provisioning attempt in the recording"
        );
    }

    #[test]
    fn capacity_zero_counts_everything() {
        let mut findings = Findings::<0>::new();
        let result = assess(
            &ProvisioningSession::new().summary(),
            &Policy::new(),
            &mut findings,
        );
        assert!(findings.is_empty());
        assert_eq!(findings.dropped(), 1);
        assert_eq!((result.emitted, result.dropped), (1, 1));
        findings.clear();
        assert_eq!(findings.dropped(), 0);
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
    }
}
