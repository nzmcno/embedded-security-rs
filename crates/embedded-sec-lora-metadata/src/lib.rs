//! `embedded-sec-lora-metadata`: offline, key-free validation of public
//! LoRaWAN PHYPayload metadata, with policy-driven findings.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The ESP32-S3 has no LoRa / sub-GHz radio. PHYPayloads are captured
//! elsewhere (a gateway's packet forwarder, or an external SX126x/SX127x
//! receiver) by an authorized operator and supplied as bytes. Nothing is
//! decrypted, the MIC is never verified and no key is accepted by any API.
//!
//! Layers:
//! - [`parse_phy_payload`] and [`mac_commands`]: bounded, borrowing parsers.
//! - [`Analyzer`]: stateful evaluation under a [`Policy`] with bounded FCnt
//!   and DevNonce tables, producing a [`Report`] of [`Finding`]s.
//!
//! ```rust,ignore
//! use embedded_sec_lora_metadata::{Analyzer, FindingCode, Policy};
//!
//! let mut policy = Policy::new();
//! policy.max_mac_payload_len = Some(59); // caller's regional limit for the DR in use
//! let mut analyzer = Analyzer::<64, 32, 8>::new(policy);
//! let report = analyzer.analyze(&phy_payload);
//! if report.findings.contains(FindingCode::FrameCounterNotIncreasing) {
//!     // replayed frame, or a device that reset its counters
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analyze;
mod error;
mod ids;
mod maccmd;
mod phy;
mod reader;
mod tables;

pub use analyze::{
    Analyzer, Evidence, Finding, FindingClass, FindingCode, Findings, MacCommandList, Policy,
    Report, Severity, MAX_FINDINGS, MAX_MAC_COMMANDS,
};
pub use error::Error;
pub use ids::{DevAddr, Eui64, Opaque};
pub use maccmd::{mac_commands, MacCommand, MacCommandIter, MacCommandKind};
pub use phy::{
    parse_phy_payload, DataMessage, Direction, FCtrl, FPortKind, JoinRequest, LorawanVersion,
    MType, Mhdr, PhyPayload, RejoinRequest, DATA_MIN_LEN, JOIN_ACCEPT_CFLIST_LEN, JOIN_ACCEPT_LEN,
    JOIN_REQUEST_LEN, MIC_LEN,
};
pub use tables::{
    DevNonceTable, FcntObservation, FcntStream, FcntTable, NonceObservation,
};
