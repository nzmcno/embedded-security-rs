//! `embedded-sec-stp-observation`: passive, bounded observation of spanning
//! tree messages (BPDUs) on the owner's own Ethernet segment.
//!
//! * [`parse_frame`] and [`parse_bpdu`] decode configuration, topology change
//!   notification, RST and MST BPDUs, standard or in PVST+ encapsulation.
//!   They accept what a bridge accepts and list the departures as
//!   [`Deviations`].
//! * [`StpMonitor`] keeps the root, the bridges and the topology changes of
//!   one segment in fixed tables and reports [`Finding`]s: root changes,
//!   bridges outside the baseline, BPDUs on an edge port, bursts of topology
//!   changes, wrong timers and damaged BPDUs.
//!
//! The crate only analyses data handed to it. It sends nothing and contains no
//! function that builds a BPDU. A finding is a hint, not proof of an attack.
//!
//! ```rust,ignore
//! use embedded_sec_stp_observation::{
//!     ExpectedBridge, Findings, StpMonitor, StpMonitorConfig, StpPolicy, MAX_FINDINGS_PER_FRAME,
//! };
//!
//! let roots = [
//!     ExpectedBridge::new(CORE_SWITCH).with_priority(4096)?,
//!     ExpectedBridge::new(BACKUP_SWITCH).with_priority(8192)?,
//! ];
//! let policy = StpPolicy { expected_roots: Some(&roots), ..StpPolicy::DEFAULT };
//! let mut monitor: StpMonitor<1, 8> = StpMonitor::new(StpMonitorConfig::DEFAULT);
//! let mut findings: Findings<MAX_FINDINGS_PER_FRAME> = Findings::new();
//!
//! monitor.observe_frame(&policy, ethernet_frame, now_ms, &mut findings);
//! for f in findings.iter() { /* f.kind(), f.severity(), evidence */ }
//! findings.clear();
//! ```
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod bpdu;
mod check;
mod deviation;
mod error;
mod finding;
mod frame;
mod id;
mod mac;
mod monitor;
mod policy;
mod state;

pub use bpdu::{
    parse_bpdu, Bpdu, BpduBody, BpduKind, Flags, MstParameters, MstiRecord, Mstis, PortRole,
    ProtocolVariant, TreeParameters, CONFIGURATION_BPDU_LEN, MAX_MSTI_RECORDS, MSTI_RECORD_LEN,
    MST_BPDU_MIN_LEN, RST_BPDU_LEN, TCN_BPDU_LEN,
};
pub use check::{TimerIssues, VectorIssue};
pub use deviation::{Deviation, Deviations};
pub use error::Error;
pub use finding::{
    Finding, FindingKind, Findings, RootChangeReason, Severity, Table, TopologyChangeSignal,
};
pub use frame::{
    parse_frame, BpduFrame, TreeId, BRIDGE_GROUP_ADDRESS, EXTREME_PVST_ADDRESS,
    PROVIDER_BRIDGE_GROUP_ADDRESS, PVST_ADDRESS,
};
pub use id::{BridgeId, PortId, Timer};
pub use mac::MacAddr;
pub use monitor::{
    BridgeSummary, Outcome, StpMonitor, StpMonitorConfig, StpStats, TreeSummary,
    MAX_FINDINGS_PER_FRAME,
};
pub use policy::{ExpectedBridge, SegmentKind, StpPolicy};
pub use state::MAX_TC_BURST_COUNT;
