//! `embedded-sec-wifi-mgmt-anomaly`: receive-only, allocation-free detection
//! of anomalies in supplied 802.11 management frames — a small building block
//! for defensive wireless intrusion detection (WIDS) on microcontrollers such
//! as the ESP32-S3 and for offline analysis on hosts.
//!
//! The caller passes each received management frame (bytes starting at Frame
//! Control, FCS removed) with [`RxMeta`] (caller clock in ms, reception
//! channel, RSSI) and a borrowed [`Policy`] to [`Detector::observe`]. The
//! detector reports typed [`Finding`]s:
//!
//! | Code | Kind | Rule |
//! |---|---|---|
//! | WMA-001 | [`FindingKind::TeardownFlood`] | ≥ `flood_threshold` deauth/disassoc frames per key in a sliding `flood_window_ms` |
//! | WMA-002 | [`FindingKind::GroupTeardownFlood`] | ≥ `group_flood_threshold` group-addressed teardown frames per key in the window |
//! | WMA-003 | [`FindingKind::UnprotectedTeardown`] | unprotected teardown in a BSS that requires PMF (configured, or MFPR advertised) |
//! | WMA-010 | [`FindingKind::RogueBssid`] | allowlisted SSID from an unlisted BSSID |
//! | WMA-011 | [`FindingKind::SecurityMismatch`] | allowlisted SSID with another security class |
//! | WMA-012 | [`FindingKind::UnexpectedChannel`] | allowlisted SSID outside its channel set |
//! | WMA-013 | [`FindingKind::PmfNotAdvertised`] | PMF-required allowlisted SSID without MFPR |
//! | WMA-020 | [`FindingKind::TsfRegression`] | TSF went backwards beyond tolerance (possible spoofing or AP restart) |
//! | WMA-021 | [`FindingKind::DsChannelMismatch`] | DS Parameter Set channel ≠ reception channel |
//! | WMA-022 | [`FindingKind::BeaconIntervalChanged`] | Beacon Interval changed for a BSSID |
//! | WMA-023 | [`FindingKind::SecurityChanged`] | security class changed for a BSSID |
//!
//! It also keeps saturating [`DetectorStats`] and a bounded reason-code
//! histogram ([`ReasonStats`]).
//!
//! All state lives in const-generic fixed tables ([`Detector`]); eviction (least
//! recently seen, ties → smallest address) and expiry ([`Detector::expire`])
//! are deterministic. The detector never reads a clock: time comes from
//! [`RxMeta::timestamp_ms`]; slightly out-of-order input is clamped, larger
//! backward jumps reset time-based state.
//!
//! The parser ([`MgmtFrame`]) is a minimal, independent implementation of the
//! management header and the few body fields needed (Reason Code; Beacon /
//! Probe Response Timestamp, Beacon Interval, Capability Information; SSID,
//! DS Parameter Set and RSN elements; Management MIC element presence). The
//! crate has no API that constructs, serializes or transmits frames.
//!
//! MAC addresses are personal data: [`MacAddr`] has a redacting `Debug` and no
//! `Display`; findings print redacted addresses and refer to allowlisted
//! networks by index. Findings are indicators — every address in a
//! management frame can be forged.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_wifi_mgmt_anomaly::{
//!     ChannelSet, DefaultDetector, DetectorConfig, KnownNetwork, MacAddr, Policy, RxMeta,
//!     SecurityClass,
//! };
//!
//! static LAB_APS: [MacAddr; 1] = [MacAddr::new([0x02, 0, 0, 0, 0, 0x01])];
//! static NETWORKS: [KnownNetwork<'static>; 1] = [KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
//!     .with_bssids(&LAB_APS)
//!     .with_channels(ChannelSet::from_channels(&[6]))
//!     .with_pmf_required(true)];
//!
//! let policy = Policy::new().with_networks(&NETWORKS);
//! let mut detector = DefaultDetector::new(DetectorConfig::new())?;
//! // In the receive path (frame without FCS):
//! if let Ok(report) = detector.observe(RxMeta::new(now_ms, channel, rssi), frame, &policy) {
//!     for finding in report.findings() {
//!         // e.g. forward `finding.code()` and `finding.kind` to the operator.
//!     }
//! }
//! detector.expire(now_ms);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod body;
mod config;
mod detector;
mod error;
mod finding;
mod frame;
mod mac;
mod policy;
mod reason;
mod stats;

pub use body::{
    BeaconInfo, BeaconKind, BodyView, ElementWalk, RsnSummary, SecurityClass, Teardown,
    TeardownKind, CAP_ESS, CAP_IBSS, CAP_PRIVACY, ELEMENT_ID_DS_PARAMETER_SET,
    ELEMENT_ID_MANAGEMENT_MIC, ELEMENT_ID_RSN, ELEMENT_ID_SSID, ELEMENT_WALK_LIMIT, RSN_CAP_MFPC,
    RSN_CAP_MFPR, SSID_MAX_LEN,
};
pub use config::{DetectorConfig, FloodKey};
pub use detector::{BssState, DefaultDetector, Detector, RxMeta};
pub use error::{ConfigError, Field, ParseError};
pub use finding::{Finding, FindingKind, FrameClass, ObserveReport, Severity, MAX_FINDINGS_PER_FRAME};
pub use frame::{
    parse_mgmt_frame, FrameControl, MgmtFrame, MgmtHeader, MgmtSubtype, FCS_LEN, MGMT_HEADER_HTC_LEN,
    MGMT_HEADER_LEN,
};
pub use mac::{MacAddr, RedactedMac};
pub use policy::{ChannelSet, KnownNetwork, PmfSource, Policy};
pub use reason::ReasonCode;
pub use stats::{DetectorStats, ReasonCount, ReasonStats};
