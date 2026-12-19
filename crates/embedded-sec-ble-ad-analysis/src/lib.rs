//! `embedded-sec-ble-ad-analysis`: bounded, allocation-free parsing,
//! validation and exact-layout beacon classification of Bluetooth LE
//! advertising data (AD) supplied by the caller.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! Layers:
//!
//! - [`iter_ad`]: lazy iterator over AD structures (Core Spec Vol 3 Part C
//!   §11) yielding [`AdStructure`] views or one [`ParseError`].
//! - [`AdStructure::decode`]: typed [`AdData`] per Supplement to the Core
//!   Specification (CSS) Part A §1, or a [`DecodeError`].
//! - [`classify`]: exact-layout iBeacon / Eddystone recognition.
//! - [`analyze`]: whole-payload validation into a fixed-capacity
//!   [`Findings`] buffer plus a [`Summary`].
//!
//! ```rust
//! use embedded_sec_ble_ad_analysis::{analyze, Findings, PayloadKind};
//!
//! // Flags 0x06, Complete Local Name "ABCD" (synthetic).
//! let payload = [0x02, 0x01, 0x06, 0x05, 0x09, b'A', b'B', b'C', b'D'];
//! let mut findings = Findings::<8>::new();
//! let summary = analyze(&payload, PayloadKind::Legacy, &mut findings);
//! assert_eq!(summary.structures, 2);
//! assert_eq!(summary.local_name, Some("ABCD"));
//! assert!(findings.is_empty());
//! ```
//!
//! Input is untrusted: nothing here panics, allocates or recurses, and all
//! work is bounded by the payload length (capped at [`EXTENDED_MAX_LEN`] in
//! [`analyze`]).
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod ad_type;
mod analysis;
pub mod beacon;
mod data;
mod error;
mod iter;

pub use ad_type::AdType;
pub use analysis::{
    analyze, Finding, FindingKind, Findings, PayloadKind, Severity, Summary, EXTENDED_MAX_LEN,
    LEGACY_MAX_LEN,
};
pub use beacon::{classify, Beacon, Classification};
pub use data::{
    AdData, AddressList, Flags, LeRole, Uuid, UuidIter, UuidList, UuidWidth, BLUETOOTH_BASE_UUID,
};
pub use error::{DecodeError, ParseError};
pub use iter::{iter_ad, AdEnd, AdIter, AdStructure};
