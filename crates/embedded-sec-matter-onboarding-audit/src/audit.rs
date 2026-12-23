//! Policy checks over decoded payloads.

use core::fmt;

use crate::manual::{parse_manual_code, ManualCode};
use crate::passcode::Passcode;
use crate::qr::{parse_qr_payloads, CommissioningFlow, DiscoveryCapabilities, QrPayload};
use crate::Error;

/// Default test discriminator of the Matter SDK
/// (connectedhomeip v1.6.1.0, `src/include/platform/CHIPDeviceConfig.h:1338`).
const SDK_TEST_DISCRIMINATOR: u16 = 0xF00;

/// What the audited label is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QaMode {
    /// Units that ship to customers. Test credentials are defects.
    Production,
    /// Development and test units. Test credentials are expected.
    Development,
}

/// Rules that depend on the product rather than on the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// What the label is meant for.
    pub mode: QaMode,
    /// Discovery capability bits that count as defined. Any other bit that is
    /// set is reported as reserved.
    pub known_discovery: DiscoveryCapabilities,
}

impl Policy {
    /// Policy for units that ship, accepting the discovery bits of
    /// [`DiscoveryCapabilities::SDK_1_6_1`].
    #[must_use]
    pub const fn production() -> Self {
        Self {
            mode: QaMode::Production,
            known_discovery: DiscoveryCapabilities::SDK_1_6_1,
        }
    }

    /// Like [`production`](Self::production), for development units.
    #[must_use]
    pub const fn development() -> Self {
        Self {
            mode: QaMode::Development,
            known_discovery: DiscoveryCapabilities::SDK_1_6_1,
        }
    }

    /// Replaces the set of defined discovery bits, for example with
    /// [`DiscoveryCapabilities::MATTER_1_0`].
    #[must_use]
    pub fn with_known_discovery(mut self, known: DiscoveryCapabilities) -> Self {
        self.known_discovery = known;
        self
    }

    /// Severity of a test credential: `production`, or `Info` in development.
    fn test_credential(&self, production: Severity) -> Severity {
        match self.mode {
            QaMode::Production => production,
            QaMode::Development => Severity::Info,
        }
    }
}

impl Default for Policy {
    /// Returns [`Policy::production`], the stricter choice.
    fn default() -> Self {
        Self::production()
    }
}

/// How serious a finding is, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, no defect.
    Info,
    /// Unusual; check that it is intended.
    Low,
    /// Violates the specification without necessarily breaking commissioning.
    Medium,
    /// Insecure, or likely to fail commissioning.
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

/// What was found. Section numbers refer to Matter Core 1.0.
///
/// No variant carries the passcode, and no message states a passcode value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The QR payload version is not 0 (§5.1.3.1). Nothing else is checked.
    QrVersionUnsupported,
    /// The padding bits are not all 0 (§5.1.3.1).
    QrPaddingNonZero,
    /// The QR text holds more than one payload (§5.1.6).
    QrConcatenated,
    /// The passcode is on the list of invalid passcodes (§5.1.7.1).
    PasscodeDisallowed,
    /// The passcode exceeds 99999998 and is not on that list (§5.1.1.6).
    PasscodeOutOfRange,
    /// The passcode is the Matter SDK's documented test default.
    PasscodeTestDefault,
    /// The discriminator is the Matter SDK's test default. A random
    /// discriminator has this value once in 4096 units, so one hit alone proves
    /// nothing.
    DiscriminatorTestDefault,
    /// The Vendor ID is a test ID, 0xFFF1–0xFFF4 (§2.5.2). Reported for
    /// [`QaMode::Production`] only.
    VendorIdTest,
    /// The Vendor ID is 0, which names no vendor (§2.5.2).
    VendorIdUnspecified,
    /// The Vendor ID is in the unallocated range 0xFFF5–0xFFFF (§2.5.2).
    VendorIdReserved,
    /// The Product ID is 0 although a vendor is named (§2.5.3).
    ProductIdZero,
    /// The commissioning flow has the reserved value 3 (§5.1.3.1).
    FlowReserved,
    /// Discovery bits outside [`Policy::known_discovery`] are set (§5.1.3.1).
    DiscoveryReservedBits,
    /// No discovery capability is set. This is a plausibility check of this
    /// crate, not a rule of the specification.
    DiscoveryNone,
    /// Optional TLV data is present. It may contain a serial number.
    TlvPresent,
    /// The TLV data is not framed as an anonymous structure (§5.1.5).
    TlvFraming,
    /// The text could not be decoded.
    Undecodable(Error),
}

impl FindingKind {
    /// Returns the stable identifier of this kind. For
    /// [`Undecodable`](Self::Undecodable) it is [`Error::code`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::QrVersionUnsupported => "MOB-QR-VERSION",
            Self::QrPaddingNonZero => "MOB-QR-PADDING",
            Self::QrConcatenated => "MOB-QR-CONCATENATED",
            Self::PasscodeDisallowed => "MOB-PASSCODE-DISALLOWED",
            Self::PasscodeOutOfRange => "MOB-PASSCODE-RANGE",
            Self::PasscodeTestDefault => "MOB-PASSCODE-TEST",
            Self::DiscriminatorTestDefault => "MOB-DISCRIMINATOR-TEST",
            Self::VendorIdTest => "MOB-VID-TEST",
            Self::VendorIdUnspecified => "MOB-VID-UNSPECIFIED",
            Self::VendorIdReserved => "MOB-VID-RESERVED",
            Self::ProductIdZero => "MOB-PID-ZERO",
            Self::FlowReserved => "MOB-FLOW-RESERVED",
            Self::DiscoveryReservedBits => "MOB-DISCOVERY-RESERVED",
            Self::DiscoveryNone => "MOB-DISCOVERY-NONE",
            Self::TlvPresent => "MOB-TLV-PRESENT",
            Self::TlvFraming => "MOB-TLV-FRAMING",
            Self::Undecodable(error) => error.code(),
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::QrVersionUnsupported => "QR payload version is not supported",
            Self::QrPaddingNonZero => "padding bits are not zero",
            Self::QrConcatenated => "QR text holds several payloads",
            Self::PasscodeDisallowed => "passcode is on the specification's invalid list",
            Self::PasscodeOutOfRange => "passcode is out of range",
            Self::PasscodeTestDefault => "passcode is the Matter SDK test default",
            Self::DiscriminatorTestDefault => "discriminator is the Matter SDK test default",
            Self::VendorIdTest => "Vendor ID is reserved for testing",
            Self::VendorIdUnspecified => "Vendor ID is unspecified",
            Self::VendorIdReserved => "Vendor ID is in the unallocated range",
            Self::ProductIdZero => "Product ID is zero",
            Self::FlowReserved => "commissioning flow has a reserved value",
            Self::DiscoveryReservedBits => "reserved discovery capability bits are set",
            Self::DiscoveryNone => "no discovery capability is set",
            Self::TlvPresent => "optional TLV data is present",
            Self::TlvFraming => "TLV data is not an anonymous structure",
            Self::Undecodable(error) => return fmt::Display::fmt(error, f),
        };
        f.write_str(message)
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Which payload of a concatenated QR text is concerned, counted from 0.
    /// Always 0 for manual codes.
    pub payload_index: u16,
    /// Severity under the policy that was applied.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (payload {}): {}",
            self.severity,
            self.kind.code(),
            self.payload_index,
            self.kind
        )
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). One payload yields
/// at most 9 findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    fn push(&mut self, payload_index: u16, severity: Severity, kind: FindingKind) {
        self.highest = self.highest.max(Some(severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(Finding {
                payload_index,
                severity,
                kind,
            });
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Iterates over the stored findings in the order of detection.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the audit found nothing at all, dropped findings included.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit into `N`.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Highest severity found, dropped findings included. `None` means that
    /// nothing was found.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }

    /// Whether a finding of this kind is stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }
}

/// Audits a decoded QR payload.
#[must_use]
pub fn audit_qr<const N: usize>(payload: &QrPayload, policy: &Policy) -> Findings<N> {
    let mut findings = Findings::new();
    check_qr(payload, policy, 0, &mut findings);
    findings
}

/// Audits a decoded manual pairing code.
///
/// The code holds only four bits of the discriminator, so the test default is
/// not reported here.
#[must_use]
pub fn audit_manual<const N: usize>(code: &ManualCode, policy: &Policy) -> Findings<N> {
    let mut findings = Findings::new();
    check_passcode(&code.passcode, policy, 0, &mut findings);
    if let (Some(vendor_id), Some(product_id)) = (code.vendor_id(), code.product_id()) {
        check_identifiers(vendor_id, product_id, policy, 0, &mut findings);
    }
    findings
}

/// Decodes and audits a QR text, including texts with several payloads.
///
/// Decoding errors become [`FindingKind::Undecodable`] findings; the remaining
/// payloads of a concatenated text are still audited.
#[must_use]
pub fn audit_qr_text<const N: usize>(text: &str, policy: &Policy) -> Findings<N> {
    let mut findings = Findings::new();
    let payloads = match parse_qr_payloads(text) {
        Ok(payloads) => payloads,
        Err(error) => {
            findings.push(0, Severity::High, FindingKind::Undecodable(error));
            return findings;
        }
    };
    if payloads.is_concatenated() {
        findings.push(0, Severity::Info, FindingKind::QrConcatenated);
    }
    for (index, payload) in payloads.enumerate() {
        // The text length limit keeps the index far below u16::MAX.
        let index = u16::try_from(index).unwrap_or(u16::MAX);
        match payload {
            Ok(payload) => check_qr(&payload, policy, index, &mut findings),
            Err(error) => findings.push(index, Severity::High, FindingKind::Undecodable(error)),
        }
    }
    findings
}

/// Decodes and audits a manual pairing code.
///
/// A decoding error becomes a single [`FindingKind::Undecodable`] finding.
#[must_use]
pub fn audit_manual_text<const N: usize>(text: &str, policy: &Policy) -> Findings<N> {
    match parse_manual_code(text) {
        Ok(code) => audit_manual(&code, policy),
        Err(error) => {
            let mut findings = Findings::new();
            findings.push(0, Severity::High, FindingKind::Undecodable(error));
            findings
        }
    }
}

fn check_qr<const N: usize>(
    payload: &QrPayload,
    policy: &Policy,
    index: u16,
    findings: &mut Findings<N>,
) {
    if payload.version() != 0 {
        // The layout of other versions is unknown, so no other field is valid.
        findings.push(index, Severity::High, FindingKind::QrVersionUnsupported);
        return;
    }

    check_passcode(&payload.passcode, policy, index, findings);
    if payload.discriminator() == SDK_TEST_DISCRIMINATOR {
        let severity = policy.test_credential(Severity::Low);
        findings.push(index, severity, FindingKind::DiscriminatorTestDefault);
    }
    check_identifiers(
        payload.vendor_id(),
        payload.product_id(),
        policy,
        index,
        findings,
    );

    if let CommissioningFlow::Reserved(_) = payload.commissioning_flow() {
        findings.push(index, Severity::High, FindingKind::FlowReserved);
    }
    if payload.discovery().bits() == 0 {
        findings.push(index, Severity::Low, FindingKind::DiscoveryNone);
    }
    if !policy.known_discovery.contains(payload.discovery()) {
        findings.push(index, Severity::Medium, FindingKind::DiscoveryReservedBits);
    }
    if payload.padding() != 0 {
        findings.push(index, Severity::Medium, FindingKind::QrPaddingNonZero);
    }
    if payload.tlv_len() != 0 {
        findings.push(index, Severity::Info, FindingKind::TlvPresent);
        if !payload.tlv_is_framed() {
            findings.push(index, Severity::Low, FindingKind::TlvFraming);
        }
    }
}

fn check_passcode<const N: usize>(
    passcode: &Passcode,
    policy: &Policy,
    index: u16,
    findings: &mut Findings<N>,
) {
    // Two listed values, 0 and 99999999, are also out of range. One finding is
    // enough for them.
    if passcode.is_disallowed() {
        findings.push(index, Severity::High, FindingKind::PasscodeDisallowed);
    } else if passcode.is_out_of_range() {
        findings.push(index, Severity::High, FindingKind::PasscodeOutOfRange);
    } else if passcode.is_sdk_test_default() {
        let severity = policy.test_credential(Severity::High);
        findings.push(index, severity, FindingKind::PasscodeTestDefault);
    }
}

fn check_identifiers<const N: usize>(
    vendor_id: u16,
    product_id: u16,
    policy: &Policy,
    index: u16,
    findings: &mut Findings<N>,
) {
    match vendor_id {
        0 => findings.push(index, Severity::Medium, FindingKind::VendorIdUnspecified),
        0xFFF1..=0xFFF4 if policy.mode == QaMode::Production => {
            findings.push(index, Severity::High, FindingKind::VendorIdTest);
        }
        0xFFF5..=0xFFFF => findings.push(index, Severity::High, FindingKind::VendorIdReserved),
        _ => {}
    }
    if product_id == 0 && vendor_id != 0 {
        findings.push(index, Severity::High, FindingKind::ProductIdZero);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_list_counts_dropped_findings_and_keeps_the_highest_severity() {
        let mut findings = Findings::<1>::new();
        findings.push(0, Severity::Low, FindingKind::DiscoveryNone);
        findings.push(1, Severity::High, FindingKind::FlowReserved);
        findings.push(2, Severity::Info, FindingKind::TlvPresent);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings.dropped(), 2);
        assert_eq!(findings.highest_severity(), Some(Severity::High));
        assert!(findings.contains(FindingKind::DiscoveryNone));
        assert!(!findings.contains(FindingKind::FlowReserved));
    }

    #[test]
    fn zero_capacity_still_reports_that_something_was_found() {
        let mut findings = Findings::<0>::new();
        assert!(findings.is_empty());
        findings.push(0, Severity::Medium, FindingKind::QrPaddingNonZero);
        assert!(!findings.is_empty());
        assert_eq!(findings.len(), 0);
        assert_eq!(findings.highest_severity(), Some(Severity::Medium));
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
    }

    #[test]
    fn default_policy_is_the_strict_one() {
        assert_eq!(Policy::default(), Policy::production());
    }
}
