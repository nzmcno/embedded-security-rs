//! `embedded-sec-espnow-observation`: receive-only analysis of supplied
//! ESP-NOW frames.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! * [`inspect_frame`] reads the metadata of one 802.11 action frame:
//!   addresses, sequence number, ESP-NOW version and lengths, or, for a
//!   protected frame, how well it matches ESP-NOW ([`ProtectedGuess`]).
//! * [`LinkTracker`] remembers pairs of sender and receiver in fixed memory
//!   and writes [`Finding`]s into a caller-owned [`Findings`] buffer.
//! * [`Baseline`] is the caller's list of expected devices and links.
//!
//! The crate has no radio access, sends nothing, decrypts nothing and handles
//! no keys. Payload octets are never stored, returned or printed; only their
//! number is. `Debug` and `Display` shorten addresses.
//!
//! The library that builds ESP-NOW frames is closed source. The README lists
//! which facts are documented, which were observed by others and which are
//! assumptions.
//!
//! ```rust,ignore
//! use embedded_sec_espnow_observation::{
//!     Baseline, Fcs, Findings, LinkTracker, MacAddr, RxMeta, TrackerConfig,
//! };
//!
//! static DEVICES: [MacAddr; 2] = [
//!     MacAddr::new([0x02, 0, 0, 0, 0, 0x01]),
//!     MacAddr::new([0x02, 0, 0, 0, 0, 0x02]),
//! ];
//! let baseline = Baseline::new(&DEVICES, &[]);
//! let mut tracker: LinkTracker<16, 4> = LinkTracker::new(TrackerConfig::DEFAULT);
//! let mut findings: Findings<16> = Findings::new();
//!
//! let meta = RxMeta::new(now_ms, Fcs::Absent).with_channel(6).with_rssi(-48);
//! match tracker.observe(&meta, frame, &baseline, &mut findings) {
//!     Ok(observation) => { /* observation.frame, observation.sender, ... */ }
//!     Err(error) => { /* not an action frame, or cut off */ }
//! }
//! for finding in findings.iter() { /* finding.code(), finding.severity() */ }
//! findings.clear();
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod baseline;
mod error;
mod finding;
mod frame;
mod issues;
mod mac;
mod tracker;

pub use baseline::{Baseline, ExpectedLink, LinkProtection, ListStatus};
pub use error::{Field, FrameError};
pub use finding::{Finding, FindingKind, Findings, Severity};
pub use frame::{
    inspect_frame, ActionFrame, Address3, CcmpHeader, Content, EspNowInfo, Fcs, ProtectedGuess,
    ProtectedInfo, Version, VersionSet, CATEGORY_VENDOR_SPECIFIC, ELEMENT_ID_VENDOR,
    ELEMENT_WALK_LIMIT, ESPNOW_ELEMENT_TYPE, ESPRESSIF_OUI, FCS_LEN, MAX_BODY_LEN_V1,
    MAX_BODY_LEN_V2, MAX_BODY_LEN_V2_EARLY, MAX_ELEMENTS_V2,
};
pub use issues::Issues;
pub use mac::{MacAddr, RedactedMac};
pub use tracker::{Link, LinkState, LinkTracker, Observation, RxMeta, TrackerConfig, TrackerStats};
