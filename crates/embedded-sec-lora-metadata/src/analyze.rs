//! Policy-driven analysis producing typed findings.

use crate::maccmd::MacCommandKind;
use crate::phy::{parse_phy_payload, DataMessage, Direction, FPortKind, LorawanVersion, PhyPayload};
use crate::tables::{DevNonceTable, FcntObservation, FcntStream, FcntTable, NonceObservation};
use crate::Error;

/// Maximum findings stored per message; more are counted in [`Findings::dropped`].
pub const MAX_FINDINGS: usize = 8;
/// Maximum MAC commands recorded per message (FOpts ≤ 15 octets).
pub const MAX_MAC_COMMANDS: usize = 15;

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
    /// Violates the message format.
    Malformed,
    /// Legal but weak or risky.
    Weak,
    /// Heuristic or context-dependent; may be benign.
    Advisory,
}

/// Stable finding codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingCode {
    /// The PHYPayload could not be decoded (see evidence).
    Malformed,
    /// MHDR Major is not LoRaWAN R1.
    UnknownMajorVersion,
    /// MType `0b110` under LoRaWAN 1.0.x, where it is RFU.
    RfuMessageType,
    /// Proprietary message type (format outside the specification).
    ProprietaryMessage,
    /// FOptsLen > 0 together with FPort 0: MAC commands in both places (invalid).
    MacCommandsInFoptsAndPort0,
    /// FPort in the RFU range 225..=255.
    RfuFPort,
    /// MACPayload longer than the caller-supplied regional maximum.
    MacPayloadExceedsRegionalMax,
    /// FCnt repeated or decreased for this DevAddr and counter stream.
    FrameCounterNotIncreasing,
    /// FCnt moved forward by more than the policy gap.
    FrameCounterGap,
    /// DevNonce already seen recently for this DevEUI.
    DevNonceReused,
    /// FOpts contains a MAC command CID that is not modelled.
    UnknownMacCommand,
    /// FOpts ends in the middle of a MAC command.
    MacCommandTruncated,
}

impl FindingCode {
    /// Default severity.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::ProprietaryMessage | Self::FrameCounterGap | Self::UnknownMacCommand => {
                Severity::Info
            }
            Self::UnknownMajorVersion
            | Self::RfuMessageType
            | Self::RfuFPort
            | Self::MacPayloadExceedsRegionalMax
            | Self::MacCommandTruncated => Severity::Low,
            Self::Malformed
            | Self::MacCommandsInFoptsAndPort0
            | Self::FrameCounterNotIncreasing
            | Self::DevNonceReused => Severity::Medium,
        }
    }

    /// Classification.
    #[must_use]
    pub const fn class(self) -> FindingClass {
        match self {
            Self::Malformed
            | Self::UnknownMajorVersion
            | Self::RfuMessageType
            | Self::MacCommandsInFoptsAndPort0
            | Self::RfuFPort
            | Self::MacPayloadExceedsRegionalMax
            | Self::MacCommandTruncated => FindingClass::Malformed,
            Self::ProprietaryMessage
            | Self::FrameCounterNotIncreasing
            | Self::FrameCounterGap
            | Self::DevNonceReused
            | Self::UnknownMacCommand => FindingClass::Advisory,
        }
    }

    /// Short static description (no message data).
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Malformed => "LoRaWAN PHYPayload could not be decoded",
            Self::UnknownMajorVersion => "MHDR major version is not LoRaWAN R1",
            Self::RfuMessageType => "message type 0b110 is RFU in LoRaWAN 1.0.x",
            Self::ProprietaryMessage => "proprietary message type",
            Self::MacCommandsInFoptsAndPort0 => {
                "MAC commands present in FOpts while FPort is 0 (not allowed)"
            }
            Self::RfuFPort => "FPort value in the RFU range 225..255",
            Self::MacPayloadExceedsRegionalMax => {
                "MACPayload longer than the configured regional maximum"
            }
            Self::FrameCounterNotIncreasing => {
                "frame counter repeated or decreased (possible replay or device counter reset)"
            }
            Self::FrameCounterGap => "frame counter advanced by more than the configured gap",
            Self::DevNonceReused => {
                "DevNonce reused for this DevEUI (possible replayed join-request or nonce state loss)"
            }
            Self::UnknownMacCommand => "MAC command identifier not modelled; FOpts not fully parsed",
            Self::MacCommandTruncated => "FOpts ends inside a MAC command",
        }
    }
}

/// Evidence attached to a finding: small values only, never payload bytes or identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Evidence {
    /// No additional evidence.
    None,
    /// The parse error.
    Error(Error),
    /// A raw field value (major, FPort, CID, DevNonce, FOptsLen).
    Value(u32),
    /// Actual vs. allowed length.
    Length {
        /// Observed length.
        actual: u32,
        /// Configured limit.
        limit: u32,
    },
    /// Previous vs. current 16-bit counter.
    Counter {
        /// Last value seen.
        previous: u16,
        /// Value in this message.
        current: u16,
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

/// Fixed-capacity finding list.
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

    /// Iterate in production order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether none were stored.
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

/// MAC command kinds decoded from cleartext FOpts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacCommandList {
    items: [Option<MacCommandKind>; MAX_MAC_COMMANDS],
    len: usize,
}

impl MacCommandList {
    const fn new() -> Self {
        Self {
            items: [None; MAX_MAC_COMMANDS],
            len: 0,
        }
    }

    fn push(&mut self, kind: MacCommandKind) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(kind);
            self.len = self.len.saturating_add(1);
        }
    }

    /// Iterate over decoded kinds in FOpts order.
    pub fn iter(&self) -> impl Iterator<Item = &MacCommandKind> + '_ {
        self.items.iter().flatten()
    }

    /// Number of decoded commands.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no command was decoded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Caller policy. Construct with [`Policy::new`] and adjust fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// LoRaWAN version of the observed network (default 1.0.x).
    pub version: LorawanVersion,
    /// Maximum MACPayload length `M` for the region/data rate in use, from the
    /// Regional Parameters document (default `None`: not checked).
    pub max_mac_payload_len: Option<u16>,
    /// Largest normal forward FCnt step (default 16384, the 1.0.x MAX_FCNT_GAP).
    pub max_fcnt_gap: u16,
    /// Track FCnt per DevAddr and stream (default `true`).
    pub track_frame_counters: bool,
    /// Track DevNonces per DevEUI (default `true`).
    pub track_dev_nonces: bool,
    /// Report proprietary messages (default `true`).
    pub flag_proprietary: bool,
}

impl Policy {
    /// Default policy (see field docs).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: LorawanVersion::V1_0,
            max_mac_payload_len: None,
            max_fcnt_gap: 16384,
            track_frame_counters: true,
            track_dev_nonces: true,
            flag_proprietary: true,
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of analysing one PHYPayload. Borrows the input; payload bytes are
/// wrapped so that `Debug` never prints them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report<'a> {
    /// Decoded PHYPayload, if decodable.
    pub phy: Option<PhyPayload<'a>>,
    /// MAC commands decoded from cleartext FOpts (LoRaWAN 1.0.x only).
    pub mac_commands: MacCommandList,
    /// Findings.
    pub findings: Findings,
}

/// Stateful analyzer: `D` FCnt streams, `E` DevEUIs with a `W`-entry DevNonce window.
#[derive(Debug, Clone)]
pub struct Analyzer<const D: usize, const E: usize, const W: usize> {
    policy: Policy,
    fcnt: FcntTable<D>,
    nonces: DevNonceTable<E, W>,
}

impl<const D: usize, const E: usize, const W: usize> Analyzer<D, E, W> {
    /// New analyzer with empty tables.
    #[must_use]
    pub const fn new(policy: Policy) -> Self {
        Self {
            policy,
            fcnt: FcntTable::new(),
            nonces: DevNonceTable::new(),
        }
    }

    /// The active policy.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// FCnt table (read-only).
    #[must_use]
    pub const fn frame_counters(&self) -> &FcntTable<D> {
        &self.fcnt
    }

    /// DevNonce table (read-only).
    #[must_use]
    pub const fn dev_nonces(&self) -> &DevNonceTable<E, W> {
        &self.nonces
    }

    /// Forget all state.
    pub fn reset(&mut self) {
        self.fcnt.clear();
        self.nonces.clear();
    }

    /// Analyse one PHYPayload. Never fails: parse errors become findings.
    pub fn analyze<'a>(&mut self, bytes: &'a [u8]) -> Report<'a> {
        let mut report = Report {
            phy: None,
            mac_commands: MacCommandList::new(),
            findings: Findings::new(),
        };
        let phy = match parse_phy_payload(bytes, self.policy.version) {
            Ok(phy) => phy,
            Err(Error::UnsupportedMajor) => {
                let major = bytes.first().map_or(0, |b| u32::from(b & 0b11));
                report
                    .findings
                    .push(Finding::new(FindingCode::UnknownMajorVersion, Evidence::Value(major)));
                return report;
            }
            Err(error) => {
                report
                    .findings
                    .push(Finding::new(FindingCode::Malformed, Evidence::Error(error)));
                return report;
            }
        };
        report.phy = Some(phy);
        match phy {
            PhyPayload::Data(data) => self.analyze_data(&data, &mut report),
            PhyPayload::JoinRequest(jr) => {
                if self.policy.track_dev_nonces
                    && self.nonces.observe(jr.dev_eui, jr.dev_nonce) == NonceObservation::Reused
                {
                    report.findings.push(Finding::new(
                        FindingCode::DevNonceReused,
                        Evidence::Value(u32::from(jr.dev_nonce)),
                    ));
                }
            }
            PhyPayload::Rfu { .. } => report
                .findings
                .push(Finding::new(FindingCode::RfuMessageType, Evidence::None)),
            PhyPayload::Proprietary { .. } => {
                if self.policy.flag_proprietary {
                    report
                        .findings
                        .push(Finding::new(FindingCode::ProprietaryMessage, Evidence::None));
                }
            }
            PhyPayload::JoinAccept { .. } | PhyPayload::RejoinRequest(_) => {}
        }
        report
    }

    fn analyze_data(&mut self, data: &DataMessage<'_>, report: &mut Report<'_>) {
        let fopts_len = data.fctrl.fopts_len();

        if let Some(limit) = self.policy.max_mac_payload_len {
            if data.mac_payload_len > usize::from(limit) {
                report.findings.push(Finding::new(
                    FindingCode::MacPayloadExceedsRegionalMax,
                    Evidence::Length {
                        actual: u32::try_from(data.mac_payload_len).unwrap_or(u32::MAX),
                        limit: u32::from(limit),
                    },
                ));
            }
        }

        if let Some(port) = data.fport {
            match FPortKind::of(port) {
                FPortKind::MacCommands if fopts_len > 0 => report.findings.push(Finding::new(
                    FindingCode::MacCommandsInFoptsAndPort0,
                    Evidence::Value(u32::from(fopts_len)),
                )),
                FPortKind::Rfu => report
                    .findings
                    .push(Finding::new(FindingCode::RfuFPort, Evidence::Value(u32::from(port)))),
                _ => {}
            }
        }

        if matches!(self.policy.version, LorawanVersion::V1_0) {
            for item in data.fopts_commands() {
                match item {
                    Ok(cmd) => report.mac_commands.push(cmd.kind),
                    Err(Error::UnknownMacCommand(cid)) => report.findings.push(Finding::new(
                        FindingCode::UnknownMacCommand,
                        Evidence::Value(u32::from(cid)),
                    )),
                    Err(error) => report.findings.push(Finding::new(
                        FindingCode::MacCommandTruncated,
                        Evidence::Error(error),
                    )),
                }
            }
        }

        if self.policy.track_frame_counters {
            let stream = match (data.direction, self.policy.version) {
                (Direction::Uplink, _) => FcntStream::Uplink,
                (Direction::Downlink, LorawanVersion::V1_0) => FcntStream::Downlink,
                (Direction::Downlink, LorawanVersion::V1_1) => match data.fport {
                    Some(p) if p > 0 => FcntStream::ApplicationDownlink,
                    _ => FcntStream::NetworkDownlink,
                },
            };
            let observation = self
                .fcnt
                .observe(data.dev_addr, stream, data.fcnt, self.policy.max_fcnt_gap);
            let current = data.fcnt;
            match observation {
                FcntObservation::First | FcntObservation::Increased => {}
                FcntObservation::Repeated { previous } | FcntObservation::Decreased { previous } => {
                    report.findings.push(Finding::new(
                        FindingCode::FrameCounterNotIncreasing,
                        Evidence::Counter { previous, current },
                    ));
                }
                FcntObservation::Jumped { previous } => report.findings.push(Finding::new(
                    FindingCode::FrameCounterGap,
                    Evidence::Counter { previous, current },
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_capacity() {
        let mut f = Findings::new();
        for _ in 0..(MAX_FINDINGS + 2) {
            f.push(Finding::new(FindingCode::RfuFPort, Evidence::None));
        }
        assert_eq!(f.len(), MAX_FINDINGS);
        assert_eq!(f.dropped(), 2);
    }

    #[test]
    fn mac_command_list_capacity() {
        let mut l = MacCommandList::new();
        for _ in 0..(MAX_MAC_COMMANDS + 1) {
            l.push(MacCommandKind::LinkCheckReq);
        }
        assert_eq!(l.len(), MAX_MAC_COMMANDS);
        assert_eq!(l.iter().count(), MAX_MAC_COMMANDS);
    }

    #[test]
    fn every_code_described() {
        let codes = [
            FindingCode::Malformed,
            FindingCode::UnknownMajorVersion,
            FindingCode::RfuMessageType,
            FindingCode::ProprietaryMessage,
            FindingCode::MacCommandsInFoptsAndPort0,
            FindingCode::RfuFPort,
            FindingCode::MacPayloadExceedsRegionalMax,
            FindingCode::FrameCounterNotIncreasing,
            FindingCode::FrameCounterGap,
            FindingCode::DevNonceReused,
            FindingCode::UnknownMacCommand,
            FindingCode::MacCommandTruncated,
        ];
        for c in codes {
            assert!(!c.description().is_empty());
            assert_eq!(Finding::new(c, Evidence::None).severity, c.severity());
        }
    }
}
