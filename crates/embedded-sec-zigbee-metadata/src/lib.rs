//! `embedded-sec-zigbee-metadata`: offline, key-free validation of public IEEE
//! 802.15.4 MAC and Zigbee NWK/APS frame metadata, with policy-driven findings.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The ESP32-S3 has no IEEE 802.15.4 radio. Frames are captured elsewhere by an
//! authorized receive-only sniffer (external transceiver) and supplied to this
//! crate as bytes. Nothing is decrypted, no MIC is verified and no key material
//! is accepted by any API.
//!
//! Layers:
//! - [`parse_mac_frame`], [`parse_beacon`], [`parse_nwk_frame`],
//!   [`parse_aps_frame`]: bounded, borrowing parsers.
//! - [`crc16_kermit`]: FCS computation.
//! - [`Analyzer`]: stateful evaluation under a [`Policy`] with bounded
//!   per-source frame counter tables, producing a [`Report`] of [`Finding`]s.
//!
//! ```rust,ignore
//! use embedded_sec_zigbee_metadata::{Analyzer, FcsMode, FindingCode, Policy};
//!
//! let mut analyzer = Analyzer::<32>::new(Policy::new());
//! let report = analyzer.analyze(&frame_bytes, FcsMode::Present);
//! for finding in report.findings.iter() {
//!     // finding.code, finding.severity, finding.evidence
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod analyze;
mod aps;
mod beacon;
mod counter;
mod crc;
mod error;
mod mac;
mod nwk;
mod reader;

#[cfg(feature = "ieee802154-bridge")]
pub mod ieee802154_bridge;

pub use address::{ExtendedAddress, ExtendedPanId};
pub use analyze::{
    Analyzer, Evidence, Finding, FindingClass, FindingCode, Findings, Policy, Report, Severity,
    MAX_FINDINGS, UNKNOWN_PAN,
};
pub use aps::{
    parse_aps_frame, ApsExtendedHeader, ApsFrame, ApsFrameControl, ApsFrameType, ApsHeader,
    DeliveryMode, Fragmentation,
};
pub use beacon::{
    parse_beacon, BeaconInfo, SuperframeSpec, ZigbeeBeaconPayload, ZIGBEE_BEACON_PAYLOAD_LEN,
};
pub use counter::{CounterKey, CounterObservation, CounterSource, CounterTable};
pub use crc::crc16_kermit;
pub use error::Error;
pub use mac::{
    parse_mac_frame, AddressingMode, AuxSecurityHeader, FcsMode, FcsStatus, FrameControl,
    FrameType, FrameVersion, HeaderIeSummary, IeTermination, KeyIdMode, MacAddress, MacFrame,
    MacHeader, MacSecurity, SecurityLevel, MAX_HEADER_IES,
};
pub use nwk::{
    parse_nwk_frame, NwkFrame, NwkFrameControl, NwkFrameType, NwkHeader, NwkKeyIdentifier,
    NwkSecurityHeader, SourceRoute,
};
