//! Policy-driven analysis producing typed findings.

use crate::aps::{parse_aps_frame, ApsFrameType, ApsHeader};
use crate::beacon::{parse_beacon, BeaconInfo};
use crate::counter::{CounterKey, CounterObservation, CounterSource, CounterTable};
use crate::mac::{
    parse_mac_frame, FcsMode, FcsStatus, FrameControl, FrameType, FrameVersion, MacAddress,
    MacHeader, MacSecurity, SecurityLevel,
};
use crate::nwk::{parse_nwk_frame, NwkFrame, NwkFrameType, NwkHeader, NwkSecurityHeader};
use crate::Error;

/// Maximum number of findings stored per frame; further findings are counted
/// in [`Findings::dropped`].
pub const MAX_FINDINGS: usize = 8;

/// PAN value used in counter keys when the frame carries no PAN ID.
pub const UNKNOWN_PAN: u16 = 0xFFFF;

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What kind of observation a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingClass {
    /// Violates the frame format.
    Malformed,
    /// Legal but weak or risky configuration.
    Weak,
    /// Heuristic or context-dependent; may be benign.
    Advisory,
}

/// Stable finding codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingCode {
    /// The MAC frame could not be decoded (see evidence).
    MacMalformed,
    /// FCS present but does not match; decoded fields may be corrupt.
    MacFcsMismatch,
    /// MAC frame version `0b11` (reserved).
    MacUnknownFrameVersion,
    /// MAC addressing mode `0b01` (reserved).
    MacReservedAddressingMode,
    /// Frame type whose layout is not decoded (reserved/multipurpose/fragment/extended).
    MacFrameLayoutNotDecoded,
    /// 2003/2006 frame with PAN ID compression but not both addresses.
    MacPanIdCompressionUnusual,
    /// Security Enabled with security level 0 (no protection).
    MacSecurityLevelNone,
    /// Security level 4: encryption without integrity protection.
    MacEncryptionWithoutIntegrity,
    /// Security Enabled in a 2003-version frame; security material not decoded.
    MacLegacySecurityNotDecoded,
    /// MAC frame counter did not increase for this source and key.
    MacFrameCounterNotIncreasing,
    /// Beacon advertises association permit (joining enabled).
    BeaconPermitJoin,
    /// Beacon payload could not be decoded.
    BeaconMalformed,
    /// NWK header could not be decoded.
    NwkMalformed,
    /// NWK frame type `0b10` (reserved).
    NwkReservedFrameType,
    /// NWK protocol version differs from the policy's expected version.
    NwkUnexpectedProtocolVersion,
    /// NWK data or command frame without NWK security.
    NwkUnsecured,
    /// NWK frame counter did not increase for this source and key sequence.
    NwkFrameCounterNotIncreasing,
    /// APS header could not be decoded.
    ApsMalformed,
    /// APS delivery mode `0b01` (reserved).
    ApsReservedDeliveryMode,
    /// APS inter-PAN frame type inside a regular NWK frame; not decoded.
    ApsNotDecoded,
    /// APS data or command frame without APS security while policy requires it.
    ApsUnsecured,
}

impl FindingCode {
    /// Default severity.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::MacFrameLayoutNotDecoded
            | Self::MacPanIdCompressionUnusual
            | Self::MacLegacySecurityNotDecoded
            | Self::ApsNotDecoded => Severity::Info,
            Self::MacFcsMismatch
            | Self::MacUnknownFrameVersion
            | Self::MacReservedAddressingMode
            | Self::MacSecurityLevelNone
            | Self::BeaconPermitJoin
            | Self::BeaconMalformed
            | Self::NwkReservedFrameType
            | Self::NwkUnexpectedProtocolVersion
            | Self::ApsMalformed
            | Self::ApsReservedDeliveryMode
            | Self::ApsUnsecured => Severity::Low,
            Self::MacMalformed
            | Self::MacEncryptionWithoutIntegrity
            | Self::MacFrameCounterNotIncreasing
            | Self::NwkMalformed
            | Self::NwkUnsecured
            | Self::NwkFrameCounterNotIncreasing => Severity::Medium,
        }
    }

    /// Classification.
    #[must_use]
    pub const fn class(self) -> FindingClass {
        match self {
            Self::MacMalformed
            | Self::MacFcsMismatch
            | Self::MacUnknownFrameVersion
            | Self::MacReservedAddressingMode
            | Self::MacPanIdCompressionUnusual
            | Self::BeaconMalformed
            | Self::NwkMalformed
            | Self::NwkReservedFrameType
            | Self::ApsMalformed
            | Self::ApsReservedDeliveryMode => FindingClass::Malformed,
            Self::MacSecurityLevelNone
            | Self::MacEncryptionWithoutIntegrity
            | Self::NwkUnsecured
            | Self::ApsUnsecured => FindingClass::Weak,
            Self::MacFrameLayoutNotDecoded
            | Self::MacLegacySecurityNotDecoded
            | Self::MacFrameCounterNotIncreasing
            | Self::BeaconPermitJoin
            | Self::NwkUnexpectedProtocolVersion
            | Self::NwkFrameCounterNotIncreasing
            | Self::ApsNotDecoded => FindingClass::Advisory,
        }
    }

    /// Short static description (no frame data).
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::MacMalformed => "IEEE 802.15.4 MAC frame could not be decoded",
            Self::MacFcsMismatch => "FCS does not match the frame contents",
            Self::MacUnknownFrameVersion => "reserved IEEE 802.15.4 frame version",
            Self::MacReservedAddressingMode => "reserved IEEE 802.15.4 addressing mode",
            Self::MacFrameLayoutNotDecoded => "frame type layout not decoded by this crate",
            Self::MacPanIdCompressionUnusual => {
                "PAN ID compression set without both addresses (2003/2006 frame)"
            }
            Self::MacSecurityLevelNone => "MAC security enabled with security level 0",
            Self::MacEncryptionWithoutIntegrity => {
                "MAC security level 4 encrypts without integrity protection"
            }
            Self::MacLegacySecurityNotDecoded => "2003-format MAC security not decoded",
            Self::MacFrameCounterNotIncreasing => {
                "MAC frame counter did not increase for this source (possible replay or state loss)"
            }
            Self::BeaconPermitJoin => "beacon advertises that association/joining is permitted",
            Self::BeaconMalformed => "beacon payload could not be decoded",
            Self::NwkMalformed => "Zigbee NWK header could not be decoded",
            Self::NwkReservedFrameType => "reserved Zigbee NWK frame type",
            Self::NwkUnexpectedProtocolVersion => "unexpected Zigbee NWK protocol version",
            Self::NwkUnsecured => "Zigbee NWK frame without network-layer security",
            Self::NwkFrameCounterNotIncreasing => {
                "NWK frame counter did not increase for this source (possible replay or state loss)"
            }
            Self::ApsMalformed => "Zigbee APS header could not be decoded",
            Self::ApsReservedDeliveryMode => "reserved Zigbee APS delivery mode",
            Self::ApsNotDecoded => "Zigbee APS inter-PAN frame type not decoded",
            Self::ApsUnsecured => "Zigbee APS frame without APS security",
        }
    }
}

/// Evidence attached to a finding: small values only, never payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Evidence {
    /// No additional evidence.
    None,
    /// The parse error that stopped decoding.
    Error(Error),
    /// A raw field value (frame version bits, frame type bits, protocol version, ...).
    Value(u32),
    /// Received vs computed FCS.
    Fcs {
        /// FCS in the frame.
        received: u16,
        /// Computed CRC.
        computed: u16,
    },
    /// Previous vs current frame counter.
    Counter {
        /// Last value seen for the source.
        previous: u32,
        /// Value in this frame.
        current: u32,
    },
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Stable code.
    pub code: FindingCode,
    /// Severity.
    pub severity: Severity,
    /// Classification.
    pub class: FindingClass,
    /// Evidence.
    pub evidence: Evidence,
}

impl Finding {
    /// Build a finding with the code's default severity and class.
    #[must_use]
    pub const fn new(code: FindingCode, evidence: Evidence) -> Self {
        Self {
            code,
            severity: code.severity(),
            class: code.class(),
            evidence,
        }
    }
}

/// Fixed-capacity list of findings for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Findings {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: u16,
}

impl Findings {
    const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len = self.len.saturating_add(1);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Iterate over stored findings in the order they were produced.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no finding was stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u16 {
        self.dropped
    }

    /// Whether a finding with `code` is stored.
    #[must_use]
    pub fn contains(&self, code: FindingCode) -> bool {
        self.iter().any(|f| f.code == code)
    }
}

/// Caller policy. Construct with [`Policy::new`] and adjust fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Decode MAC data payloads as Zigbee NWK frames (default `true`). Disable
    /// for non-Zigbee 802.15.4 traffic (6LoWPAN/Thread).
    pub decode_nwk: bool,
    /// Report NWK data/command frames without NWK security (default `true`).
    pub require_nwk_security: bool,
    /// Report APS data/command frames without APS security (default `false`;
    /// most Zigbee 3.0 application traffic relies on NWK security only).
    pub require_aps_security: bool,
    /// Report beacons with association permit set (default `true`).
    pub flag_permit_join: bool,
    /// Track MAC and NWK frame counters (default `true`).
    pub track_counters: bool,
    /// Expected NWK protocol version (default 2: Zigbee 2006/2007/PRO).
    pub expected_nwk_protocol_version: u8,
}

impl Policy {
    /// Default policy (see field docs).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            decode_nwk: true,
            require_nwk_security: true,
            require_aps_security: false,
            flag_permit_join: true,
            track_counters: true,
            expected_nwk_protocol_version: 2,
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of analysing one frame. Holds metadata only (no payload bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// MAC header, if decoded.
    pub mac: Option<MacHeader>,
    /// FCS status.
    pub fcs: FcsStatus,
    /// Beacon metadata, for 2003/2006 beacon frames.
    pub beacon: Option<BeaconInfo>,
    /// NWK header, for Zigbee data frames.
    pub nwk: Option<NwkHeader>,
    /// NWK auxiliary security header metadata.
    pub nwk_security: Option<NwkSecurityHeader>,
    /// APS header, for unsecured NWK data frames.
    pub aps: Option<ApsHeader>,
    /// Findings.
    pub findings: Findings,
}

impl Report {
    const fn empty() -> Self {
        Self {
            mac: None,
            fcs: FcsStatus::NotPresent,
            beacon: None,
            nwk: None,
            nwk_security: None,
            aps: None,
            findings: Findings::new(),
        }
    }
}

/// Stateful analyzer with two bounded counter tables of `N` entries each
/// (MAC auxiliary-header counters and NWK auxiliary-header counters).
#[derive(Debug, Clone)]
pub struct Analyzer<const N: usize> {
    policy: Policy,
    mac_counters: CounterTable<N>,
    nwk_counters: CounterTable<N>,
}

fn counter_finding(code: FindingCode, observation: CounterObservation, current: u32) -> Option<Finding> {
    match observation {
        CounterObservation::First | CounterObservation::Increased => None,
        CounterObservation::Repeated { previous } | CounterObservation::Decreased { previous } => {
            Some(Finding::new(code, Evidence::Counter { previous, current }))
        }
    }
}

fn mac_error_finding(error: Error, frame: &[u8]) -> Finding {
    // Frame control is the first two octets; used only to attach the raw code point.
    let fc = match frame.first_chunk::<2>() {
        Some(b) => FrameControl::from_raw(u16::from_le_bytes(*b)),
        None => return Finding::new(FindingCode::MacMalformed, Evidence::Error(error)),
    };
    match error {
        Error::ReservedFrameVersion => Finding::new(
            FindingCode::MacUnknownFrameVersion,
            Evidence::Value(u32::from((fc.raw() >> 12) & 0b11)),
        ),
        Error::ReservedAddressingMode => Finding::new(
            FindingCode::MacReservedAddressingMode,
            Evidence::Value(u32::from(fc.raw())),
        ),
        Error::UnsupportedFrameLayout => Finding::new(
            FindingCode::MacFrameLayoutNotDecoded,
            Evidence::Value(u32::from(fc.frame_type().to_bits())),
        ),
        other => Finding::new(FindingCode::MacMalformed, Evidence::Error(other)),
    }
}

fn mac_counter_source(h: &MacHeader) -> Option<CounterSource> {
    match h.src_addr? {
        MacAddress::Extended(e) => Some(CounterSource::Extended(e)),
        MacAddress::Short(address) => Some(CounterSource::Short {
            pan: h.src_pan_effective().unwrap_or(UNKNOWN_PAN),
            address,
        }),
    }
}

fn nwk_counter_source(mac: &MacHeader, nwk: &NwkFrame<'_>, sec: &NwkSecurityHeader) -> Option<CounterSource> {
    if let Some(e) = sec.source_address.or(nwk.header.src_ieee) {
        return Some(CounterSource::Extended(e));
    }
    nwk.header.src_addr.map(|address| CounterSource::Short {
        pan: mac.pan_effective().unwrap_or(UNKNOWN_PAN),
        address,
    })
}

impl<const N: usize> Analyzer<N> {
    /// New analyzer with empty counter tables.
    #[must_use]
    pub const fn new(policy: Policy) -> Self {
        Self {
            policy,
            mac_counters: CounterTable::new(),
            nwk_counters: CounterTable::new(),
        }
    }

    /// The active policy.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// MAC counter table (read-only, e.g. for eviction statistics).
    #[must_use]
    pub const fn mac_counters(&self) -> &CounterTable<N> {
        &self.mac_counters
    }

    /// NWK counter table (read-only).
    #[must_use]
    pub const fn nwk_counters(&self) -> &CounterTable<N> {
        &self.nwk_counters
    }

    /// Forget all counter state.
    pub fn reset(&mut self) {
        self.mac_counters.clear();
        self.nwk_counters.clear();
    }

    /// Analyse one PSDU. Never fails: parse errors become findings.
    ///
    /// Counter tables are not updated for frames whose FCS mismatches.
    pub fn analyze(&mut self, frame: &[u8], fcs: FcsMode) -> Report {
        let mut report = Report::empty();
        let mac = match parse_mac_frame(frame, fcs) {
            Ok(mac) => mac,
            Err(error) => {
                report.findings.push(mac_error_finding(error, frame));
                return report;
            }
        };
        let h = mac.header;
        report.mac = Some(h);
        report.fcs = mac.fcs;

        let trusted = if let FcsStatus::Mismatch { received, computed } = mac.fcs {
            report.findings.push(Finding::new(
                FindingCode::MacFcsMismatch,
                Evidence::Fcs { received, computed },
            ));
            false
        } else {
            true
        };
        let track = trusted && self.policy.track_counters;

        if h.pan_id_compression_unusual() {
            report.findings.push(Finding::new(
                FindingCode::MacPanIdCompressionUnusual,
                Evidence::Value(u32::from(h.frame_control.raw())),
            ));
        }

        let payload_cleartext = match h.security {
            MacSecurity::Disabled => true,
            MacSecurity::Legacy2003 => {
                report.findings.push(Finding::new(
                    FindingCode::MacLegacySecurityNotDecoded,
                    Evidence::None,
                ));
                false
            }
            MacSecurity::Auxiliary(aux) => {
                match aux.security_level {
                    SecurityLevel::None => report.findings.push(Finding::new(
                        FindingCode::MacSecurityLevelNone,
                        Evidence::None,
                    )),
                    SecurityLevel::Enc => report.findings.push(Finding::new(
                        FindingCode::MacEncryptionWithoutIntegrity,
                        Evidence::None,
                    )),
                    _ => {}
                }
                if let (true, Some(counter), Some(source)) =
                    (track, aux.frame_counter, mac_counter_source(&h))
                {
                    let key = CounterKey {
                        source,
                        key_tag: aux.key_index.unwrap_or(0),
                    };
                    let observation = self.mac_counters.observe(key, counter);
                    if let Some(f) =
                        counter_finding(FindingCode::MacFrameCounterNotIncreasing, observation, counter)
                    {
                        report.findings.push(f);
                    }
                }
                !aux.security_level.encrypts()
            }
        };

        if !payload_cleartext {
            return report;
        }

        let legacy_version = matches!(
            h.frame_control.frame_version(),
            FrameVersion::Ieee2003 | FrameVersion::Ieee2006
        );
        match h.frame_control.frame_type() {
            FrameType::Beacon if legacy_version => match parse_beacon(mac.payload) {
                Ok(beacon) => {
                    report.beacon = Some(beacon);
                    if self.policy.flag_permit_join && beacon.superframe.association_permit() {
                        report.findings.push(Finding::new(
                            FindingCode::BeaconPermitJoin,
                            Evidence::Value(u32::from(beacon.superframe.raw())),
                        ));
                    }
                }
                Err(error) => report
                    .findings
                    .push(Finding::new(FindingCode::BeaconMalformed, Evidence::Error(error))),
            },
            FrameType::Data if self.policy.decode_nwk && !h.payload_ies_follow() => {
                self.analyze_nwk(&h, mac.payload, track, &mut report);
            }
            _ => {}
        }
        report
    }

    fn analyze_nwk(&mut self, mac: &MacHeader, payload: &[u8], track: bool, report: &mut Report) {
        let nwk = match parse_nwk_frame(payload) {
            Ok(nwk) => nwk,
            Err(Error::NwkReservedFrameType) => {
                let raw = payload
                    .first_chunk::<2>()
                    .map_or(0, |b| u32::from(u16::from_le_bytes(*b)));
                report.findings.push(Finding::new(
                    FindingCode::NwkReservedFrameType,
                    Evidence::Value(raw),
                ));
                return;
            }
            Err(error) => {
                report
                    .findings
                    .push(Finding::new(FindingCode::NwkMalformed, Evidence::Error(error)));
                return;
            }
        };
        report.nwk = Some(nwk.header);
        report.nwk_security = nwk.security;
        let fc = nwk.header.frame_control;
        let frame_type = fc.frame_type();
        if matches!(frame_type, NwkFrameType::InterPan) {
            // Stub header: no addressing, no NWK security by design, APS not decoded.
            return;
        }
        if fc.protocol_version() != self.policy.expected_nwk_protocol_version {
            report.findings.push(Finding::new(
                FindingCode::NwkUnexpectedProtocolVersion,
                Evidence::Value(u32::from(fc.protocol_version())),
            ));
        }
        match nwk.security {
            Some(sec) => {
                if track {
                    if let Some(source) = nwk_counter_source(mac, &nwk, &sec) {
                        let key = CounterKey {
                            source,
                            key_tag: sec.key_sequence_number.unwrap_or(0),
                        };
                        let observation = self.nwk_counters.observe(key, sec.frame_counter);
                        if let Some(f) = counter_finding(
                            FindingCode::NwkFrameCounterNotIncreasing,
                            observation,
                            sec.frame_counter,
                        ) {
                            report.findings.push(f);
                        }
                    }
                }
            }
            None => {
                if self.policy.require_nwk_security {
                    report.findings.push(Finding::new(
                        FindingCode::NwkUnsecured,
                        Evidence::Value(u32::from(fc.raw())),
                    ));
                }
                if matches!(frame_type, NwkFrameType::Data) {
                    self.analyze_aps(nwk.payload, report);
                }
            }
        }
    }

    fn analyze_aps(&self, payload: &[u8], report: &mut Report) {
        match parse_aps_frame(payload) {
            Ok(aps) => {
                report.aps = Some(aps.header);
                let fc = aps.header.frame_control;
                let relevant = matches!(fc.frame_type(), ApsFrameType::Data | ApsFrameType::Command);
                if self.policy.require_aps_security && relevant && !fc.security() {
                    report.findings.push(Finding::new(
                        FindingCode::ApsUnsecured,
                        Evidence::Value(u32::from(fc.raw())),
                    ));
                }
            }
            Err(Error::ApsReservedDeliveryMode) => report.findings.push(Finding::new(
                FindingCode::ApsReservedDeliveryMode,
                Evidence::None,
            )),
            Err(Error::ApsUnsupportedFrameType) => report
                .findings
                .push(Finding::new(FindingCode::ApsNotDecoded, Evidence::None)),
            Err(error) => report
                .findings
                .push(Finding::new(FindingCode::ApsMalformed, Evidence::Error(error))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_capacity_and_dropped() {
        let mut f = Findings::new();
        for _ in 0..(MAX_FINDINGS + 3) {
            f.push(Finding::new(FindingCode::NwkUnsecured, Evidence::None));
        }
        assert_eq!(f.len(), MAX_FINDINGS);
        assert_eq!(f.dropped(), 3);
        assert_eq!(f.iter().count(), MAX_FINDINGS);
        assert!(f.contains(FindingCode::NwkUnsecured));
        assert!(!f.contains(FindingCode::ApsUnsecured));
    }

    #[test]
    fn every_code_has_description() {
        let codes = [
            FindingCode::MacMalformed,
            FindingCode::MacFcsMismatch,
            FindingCode::MacUnknownFrameVersion,
            FindingCode::MacReservedAddressingMode,
            FindingCode::MacFrameLayoutNotDecoded,
            FindingCode::MacPanIdCompressionUnusual,
            FindingCode::MacSecurityLevelNone,
            FindingCode::MacEncryptionWithoutIntegrity,
            FindingCode::MacLegacySecurityNotDecoded,
            FindingCode::MacFrameCounterNotIncreasing,
            FindingCode::BeaconPermitJoin,
            FindingCode::BeaconMalformed,
            FindingCode::NwkMalformed,
            FindingCode::NwkReservedFrameType,
            FindingCode::NwkUnexpectedProtocolVersion,
            FindingCode::NwkUnsecured,
            FindingCode::NwkFrameCounterNotIncreasing,
            FindingCode::ApsMalformed,
            FindingCode::ApsReservedDeliveryMode,
            FindingCode::ApsNotDecoded,
            FindingCode::ApsUnsecured,
        ];
        for c in codes {
            assert!(!c.description().is_empty());
            let f = Finding::new(c, Evidence::None);
            assert_eq!(f.severity, c.severity());
            assert_eq!(f.class, c.class());
        }
    }

    #[test]
    fn empty_frame_is_malformed() {
        let mut a = Analyzer::<4>::new(Policy::new());
        let r = a.analyze(&[], FcsMode::Absent);
        assert!(r.mac.is_none());
        assert!(r.findings.contains(FindingCode::MacMalformed));
        let r = a.analyze(&[0x41], FcsMode::Present);
        assert!(r.findings.contains(FindingCode::MacMalformed));
    }
}
