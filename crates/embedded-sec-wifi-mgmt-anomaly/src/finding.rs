//! Typed findings.
//!
//! Every finding is an *indicator* computed from frames whose addresses can be
//! forged; none of them attributes an attack to a device. MAC addresses inside
//! findings print redacted (`Debug` and `Display`); the full value is only
//! reachable through [`crate::MacAddr::octets`]. Allowlisted networks are
//! referenced by their index in [`crate::Policy::networks`], never by SSID.

use core::fmt;

use crate::body::{SecurityClass, TeardownKind};
use crate::config::FloodKey;
use crate::mac::MacAddr;
use crate::policy::PmfSource;
use crate::reason::ReasonCode;

/// Maximum findings reported for one frame; extra ones are counted as dropped.
pub const MAX_FINDINGS_PER_FRAME: usize = 8;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational / likely benign.
    Low,
    /// Suspicious; review.
    Medium,
    /// Strong indicator of spoofing or denial of service.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// WMA-001: teardown (deauth + disassoc) frames for one key reached
    /// `flood_threshold` within `flood_window_ms`.
    TeardownFlood {
        /// The BSSID or transmitter the frames were counted against.
        key: MacAddr,
        /// Which address `key` is.
        key_kind: FloodKey,
        /// Frames in the window (capped at the history capacity `W`).
        frames_in_window: u16,
        /// Window length (ms).
        window_ms: u64,
        /// Kind of the frame that crossed the threshold.
        last_kind: TeardownKind,
        /// Its reason code (`None` if encrypted).
        last_reason: Option<ReasonCode>,
    },
    /// WMA-002: group-addressed teardown frames for one key reached
    /// `group_flood_threshold` within `flood_window_ms`.
    GroupTeardownFlood {
        /// The BSSID or transmitter the frames were counted against.
        key: MacAddr,
        /// Which address `key` is.
        key_kind: FloodKey,
        /// Group-addressed frames in the window (capped at `W`).
        frames_in_window: u16,
        /// Window length (ms).
        window_ms: u64,
        /// Kind of the frame that crossed the threshold.
        last_kind: TeardownKind,
        /// Its reason code (`None` if encrypted).
        last_reason: Option<ReasonCode>,
    },
    /// WMA-003: an unprotected teardown frame (individually addressed without
    /// the Protected bit, or group addressed without a Management MIC element)
    /// in a BSS that requires PMF. PMF stations are expected to discard such
    /// frames; this indicates spoofing or a peer that lost its keys.
    UnprotectedTeardown {
        /// BSSID (Address 3).
        bssid: MacAddr,
        /// Transmitter (Address 2).
        transmitter: MacAddr,
        /// Receiver (Address 1).
        receiver: MacAddr,
        /// Deauthentication or Disassociation.
        kind: TeardownKind,
        /// Reason code.
        reason: Option<ReasonCode>,
        /// Receiver was a group address.
        group_addressed: bool,
        /// Why the BSS is considered PMF-required.
        pmf_source: PmfSource,
    },
    /// WMA-010: an allowlisted SSID from a BSSID outside its allowlist.
    RogueBssid {
        /// Observed BSSID.
        bssid: MacAddr,
        /// Index into `Policy::networks`.
        network_index: u16,
    },
    /// WMA-011: an allowlisted SSID with a different security class.
    SecurityMismatch {
        /// Observed BSSID.
        bssid: MacAddr,
        /// Index into `Policy::networks`.
        network_index: u16,
        /// Expected class.
        expected: SecurityClass,
        /// Observed class.
        observed: SecurityClass,
    },
    /// WMA-012: an allowlisted SSID on a channel outside its expected set.
    UnexpectedChannel {
        /// Observed BSSID.
        bssid: MacAddr,
        /// Index into `Policy::networks`.
        network_index: u16,
        /// DS Parameter Set channel, or the reception channel if absent.
        channel: u8,
    },
    /// WMA-013: a PMF-required allowlisted network advertising RSN without
    /// MFPR (possible downgrade / impersonation).
    PmfNotAdvertised {
        /// Observed BSSID.
        bssid: MacAddr,
        /// Index into `Policy::networks`.
        network_index: u16,
    },
    /// WMA-020: TSF moved backwards by more than `tsf_tolerance_us`. Possible
    /// BSSID spoofing (a second transmitter) or an AP restart.
    TsfRegression {
        /// BSSID.
        bssid: MacAddr,
        /// Previous TSF (µs).
        previous_tsf: u64,
        /// Current TSF (µs).
        current_tsf: u64,
    },
    /// WMA-021: DS Parameter Set channel differs from the reception channel by
    /// more than `ds_channel_tolerance`.
    DsChannelMismatch {
        /// BSSID.
        bssid: MacAddr,
        /// Channel in the DS Parameter Set element.
        ds_channel: u8,
        /// Channel the frame was received on.
        rx_channel: u8,
    },
    /// WMA-022: Beacon Interval changed for a BSSID.
    BeaconIntervalChanged {
        /// BSSID.
        bssid: MacAddr,
        /// Previous interval (TU).
        previous: u16,
        /// Current interval (TU).
        current: u16,
    },
    /// WMA-023: security class changed for a BSSID.
    SecurityChanged {
        /// BSSID.
        bssid: MacAddr,
        /// Previous class.
        previous: SecurityClass,
        /// Current class.
        current: SecurityClass,
    },
}

impl FindingKind {
    /// Stable finding code (`WMA-0xx`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TeardownFlood { .. } => "WMA-001",
            Self::GroupTeardownFlood { .. } => "WMA-002",
            Self::UnprotectedTeardown { .. } => "WMA-003",
            Self::RogueBssid { .. } => "WMA-010",
            Self::SecurityMismatch { .. } => "WMA-011",
            Self::UnexpectedChannel { .. } => "WMA-012",
            Self::PmfNotAdvertised { .. } => "WMA-013",
            Self::TsfRegression { .. } => "WMA-020",
            Self::DsChannelMismatch { .. } => "WMA-021",
            Self::BeaconIntervalChanged { .. } => "WMA-022",
            Self::SecurityChanged { .. } => "WMA-023",
        }
    }

    /// Default severity of this kind.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::TeardownFlood { .. }
            | Self::GroupTeardownFlood { .. }
            | Self::RogueBssid { .. }
            | Self::SecurityMismatch { .. }
            | Self::SecurityChanged { .. } => Severity::High,
            Self::UnprotectedTeardown { .. }
            | Self::UnexpectedChannel { .. }
            | Self::PmfNotAdvertised { .. }
            | Self::TsfRegression { .. } => Severity::Medium,
            Self::DsChannelMismatch { .. } | Self::BeaconIntervalChanged { .. } => Severity::Low,
        }
    }

    /// The BSSID or key address the finding is about.
    #[must_use]
    pub const fn subject(&self) -> MacAddr {
        match self {
            Self::TeardownFlood { key, .. } | Self::GroupTeardownFlood { key, .. } => *key,
            Self::UnprotectedTeardown { bssid, .. }
            | Self::RogueBssid { bssid, .. }
            | Self::SecurityMismatch { bssid, .. }
            | Self::UnexpectedChannel { bssid, .. }
            | Self::PmfNotAdvertised { bssid, .. }
            | Self::TsfRegression { bssid, .. }
            | Self::DsChannelMismatch { bssid, .. }
            | Self::BeaconIntervalChanged { bssid, .. }
            | Self::SecurityChanged { bssid, .. } => *bssid,
        }
    }

    /// Bit used to suppress repeats of BSS-scoped kinds (0 for others).
    pub(crate) const fn bss_bit(&self) -> u8 {
        match self {
            Self::RogueBssid { .. } => 0x01,
            Self::SecurityMismatch { .. } => 0x02,
            Self::UnexpectedChannel { .. } => 0x04,
            Self::PmfNotAdvertised { .. } => 0x08,
            Self::TsfRegression { .. } => 0x10,
            Self::DsChannelMismatch { .. } => 0x20,
            Self::BeaconIntervalChanged { .. } => 0x40,
            Self::SecurityChanged { .. } => 0x80,
            Self::TeardownFlood { .. }
            | Self::GroupTeardownFlood { .. }
            | Self::UnprotectedTeardown { .. } => 0,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TeardownFlood {
                key,
                key_kind,
                frames_in_window,
                window_ms,
                ..
            } => write!(
                f,
                "teardown flood: {frames_in_window} frames in {window_ms} ms for {} {}",
                key_name(*key_kind),
                key.redacted()
            ),
            Self::GroupTeardownFlood {
                key,
                key_kind,
                frames_in_window,
                window_ms,
                ..
            } => write!(
                f,
                "group-addressed teardown flood: {frames_in_window} frames in {window_ms} ms for {} {}",
                key_name(*key_kind),
                key.redacted()
            ),
            Self::UnprotectedTeardown {
                bssid,
                kind,
                group_addressed,
                pmf_source,
                ..
            } => write!(
                f,
                "unprotected {}{kind} in pmf-required bss {} ({pmf_source})",
                if *group_addressed { "group-addressed " } else { "" },
                bssid.redacted()
            ),
            Self::RogueBssid {
                bssid,
                network_index,
            } => write!(
                f,
                "allowlisted network #{network_index} seen from unlisted bssid {}",
                bssid.redacted()
            ),
            Self::SecurityMismatch {
                bssid,
                network_index,
                expected,
                observed,
            } => write!(
                f,
                "allowlisted network #{network_index} from {} advertises {observed}, expected {expected}",
                bssid.redacted()
            ),
            Self::UnexpectedChannel {
                bssid,
                network_index,
                channel,
            } => write!(
                f,
                "allowlisted network #{network_index} from {} on unexpected channel {channel}",
                bssid.redacted()
            ),
            Self::PmfNotAdvertised {
                bssid,
                network_index,
            } => write!(
                f,
                "pmf-required network #{network_index} from {} does not advertise mfpr",
                bssid.redacted()
            ),
            Self::TsfRegression {
                bssid,
                previous_tsf,
                current_tsf,
            } => write!(
                f,
                "tsf went backwards for {} ({previous_tsf} -> {current_tsf} us): possible bssid spoofing or ap restart",
                bssid.redacted()
            ),
            Self::DsChannelMismatch {
                bssid,
                ds_channel,
                rx_channel,
            } => write!(
                f,
                "{} advertises channel {ds_channel} but was received on {rx_channel}",
                bssid.redacted()
            ),
            Self::BeaconIntervalChanged {
                bssid,
                previous,
                current,
            } => write!(
                f,
                "beacon interval of {} changed {previous} -> {current} tu",
                bssid.redacted()
            ),
            Self::SecurityChanged {
                bssid,
                previous,
                current,
            } => write!(
                f,
                "security of {} changed {previous} -> {current}",
                bssid.redacted()
            ),
        }
    }
}

const fn key_name(key: FloodKey) -> &'static str {
    match key {
        FloodKey::Bssid => "bssid",
        FloodKey::Transmitter => "transmitter",
    }
}

/// One finding with the receive metadata of the frame that triggered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was detected.
    pub kind: FindingKind,
    /// Severity (currently `kind.severity()`).
    pub severity: Severity,
    /// Detector time of the triggering frame (ms, after reorder clamping).
    pub at_ms: u64,
    /// Reception channel of the triggering frame.
    pub channel: u8,
    /// RSSI of the triggering frame (dBm).
    pub rssi_dbm: i8,
}

impl Finding {
    pub(crate) const fn new(kind: FindingKind, at_ms: u64, channel: u8, rssi_dbm: i8) -> Self {
        Self {
            severity: kind.severity(),
            kind,
            at_ms,
            channel,
            rssi_dbm,
        }
    }

    /// Stable finding code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{}] t={} ms ch={} rssi={} dBm: {}",
            self.code(),
            self.severity,
            self.at_ms,
            self.channel,
            self.rssi_dbm,
            self.kind
        )
    }
}

/// How the detector classified a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FrameClass {
    /// Deauthentication or Disassociation.
    Teardown(TeardownKind),
    /// Beacon or Probe Response.
    BeaconLike,
    /// Protected body that was not interpreted.
    Encrypted,
    /// Other management subtype (not analysed).
    Other,
}

/// Result of observing one frame: up to [`MAX_FINDINGS_PER_FRAME`] findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserveReport {
    findings: [Option<Finding>; MAX_FINDINGS_PER_FRAME],
    len: u8,
    dropped: u8,
    class: FrameClass,
}

impl ObserveReport {
    pub(crate) const fn new(class: FrameClass) -> Self {
        Self {
            findings: [None; MAX_FINDINGS_PER_FRAME],
            len: 0,
            dropped: 0,
            class,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        match self.findings.get_mut(usize::from(self.len)) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Findings in detection order.
    pub fn findings(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.findings.iter().flatten()
    }

    /// Number of findings stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// `true` when no finding was stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (normally 0).
    #[must_use]
    pub const fn dropped(&self) -> u8 {
        self.dropped
    }

    /// How the frame was classified.
    #[must_use]
    pub const fn class(&self) -> FrameClass {
        self.class
    }

    /// `true` if a finding with `code` is present.
    #[must_use]
    pub fn contains(&self, code: &str) -> bool {
        self.findings().any(|f| f.code() == code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    const AP: MacAddr = MacAddr::new([0x02, 0, 0, 0xaa, 0xbb, 0xcc]);

    fn all_kinds() -> [FindingKind; 11] {
        [
            FindingKind::TeardownFlood {
                key: AP,
                key_kind: FloodKey::Bssid,
                frames_in_window: 10,
                window_ms: 1000,
                last_kind: TeardownKind::Deauthentication,
                last_reason: Some(ReasonCode::Class3FromNonAssociated),
            },
            FindingKind::GroupTeardownFlood {
                key: AP,
                key_kind: FloodKey::Transmitter,
                frames_in_window: 3,
                window_ms: 1000,
                last_kind: TeardownKind::Disassociation,
                last_reason: None,
            },
            FindingKind::UnprotectedTeardown {
                bssid: AP,
                transmitter: AP,
                receiver: MacAddr::BROADCAST,
                kind: TeardownKind::Deauthentication,
                reason: Some(ReasonCode::Unspecified),
                group_addressed: true,
                pmf_source: PmfSource::Advertised,
            },
            FindingKind::RogueBssid {
                bssid: AP,
                network_index: 0,
            },
            FindingKind::SecurityMismatch {
                bssid: AP,
                network_index: 1,
                expected: SecurityClass::Rsn,
                observed: SecurityClass::Open,
            },
            FindingKind::UnexpectedChannel {
                bssid: AP,
                network_index: 2,
                channel: 13,
            },
            FindingKind::PmfNotAdvertised {
                bssid: AP,
                network_index: 3,
            },
            FindingKind::TsfRegression {
                bssid: AP,
                previous_tsf: 2_000,
                current_tsf: 1_000,
            },
            FindingKind::DsChannelMismatch {
                bssid: AP,
                ds_channel: 1,
                rx_channel: 6,
            },
            FindingKind::BeaconIntervalChanged {
                bssid: AP,
                previous: 100,
                current: 200,
            },
            FindingKind::SecurityChanged {
                bssid: AP,
                previous: SecurityClass::Rsn,
                current: SecurityClass::Open,
            },
        ]
    }

    #[test]
    fn codes_are_unique_and_bits_distinct() {
        let kinds = all_kinds();
        let mut bits = 0u8;
        for (i, a) in kinds.iter().enumerate() {
            for b in kinds.iter().skip(i + 1) {
                assert_ne!(a.code(), b.code());
            }
            assert_eq!(bits & a.bss_bit(), 0);
            bits |= a.bss_bit();
            assert_eq!(a.subject(), AP);
        }
        assert_eq!(bits, 0xff);
    }

    #[test]
    fn display_and_debug_redact_addresses() {
        for kind in all_kinds() {
            let f = Finding::new(kind, 5, 6, -40);
            let d = f.to_string();
            assert!(d.starts_with(kind.code()), "{d}");
            assert!(d.contains("02:00:00:**:**:**"), "{d}");
            assert!(!d.contains("aa:bb:cc"), "{d}");
            let dbg = format!("{f:?}");
            assert!(!dbg.contains("aa:bb:cc"), "{dbg}");
            assert!(!dbg.contains("170"), "{dbg}"); // 0xaa as decimal
        }
    }

    #[test]
    fn severities() {
        let kinds = all_kinds();
        assert_eq!(kinds[0].severity(), Severity::High);
        assert_eq!(kinds[2].severity(), Severity::Medium);
        assert_eq!(kinds[7].severity(), Severity::Medium);
        assert_eq!(kinds[8].severity(), Severity::Low);
        assert!(Severity::High > Severity::Low);
    }

    #[test]
    fn report_capacity() {
        let mut r = ObserveReport::new(FrameClass::BeaconLike);
        assert!(r.is_empty());
        for (i, kind) in all_kinds().iter().enumerate() {
            r.push(Finding::new(*kind, i as u64, 1, -50));
        }
        assert_eq!(r.len(), MAX_FINDINGS_PER_FRAME);
        assert_eq!(r.dropped(), 3);
        assert_eq!(r.findings().count(), MAX_FINDINGS_PER_FRAME);
        assert!(r.contains("WMA-001"));
        assert!(!r.contains("WMA-023"));
        assert_eq!(r.class(), FrameClass::BeaconLike);
    }
}
