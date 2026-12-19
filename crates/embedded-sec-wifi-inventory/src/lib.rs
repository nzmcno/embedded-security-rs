//! `embedded-sec-wifi-inventory`: a bounded, allocation-free inventory of
//! Wi-Fi access points keyed by BSSID, with privacy-aware export.
//!
//! The caller feeds [`ApObservation`]s (BSSID, SSID, channel, RSSI, an opaque
//! security byte and a caller-supplied timestamp) — typically extracted from
//! beacons or probe responses during an authorized survey — into an
//! [`Inventory<N>`]. The table deduplicates by BSSID, tracks first/last seen
//! and a sighting count, applies a configurable [`EvictionPolicy`] when full,
//! expires entries by age and iterates in ascending BSSID order.
//!
//! BSSIDs and SSIDs are treated as personal data: [`Bssid`] and [`Ssid`]
//! have redacting `Debug` output, and [`ExportPolicy`] masks BSSIDs (OUI only,
//! zeroed low bits, or omitted) and suppresses SSIDs before records leave the
//! device. With the `pseudonymize` feature, `Pseudonymizer` derives keyed
//! HMAC-SHA256 tokens (RustCrypto `hmac` + `sha2`) so exports can be
//! correlated without revealing identifiers. [`Bssid::is_locally_administered`]
//! surfaces the bit that randomized MAC addresses set.
//!
//! No frame parsing, radio control or clock access happens here.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_wifi_inventory::{
//!     ApObservation, Bssid, EvictionPolicy, ExportPolicy, Inventory, Ssid,
//! };
//!
//! let mut inv: Inventory<32> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);
//! let bssid = Bssid::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
//! inv.observe(&ApObservation::new(bssid, Ssid::new(b"lab-ap-1")?, 6, -52, 1_000))?;
//! inv.expire(120_000, 60_000);
//! for ap in inv.export_iter(ExportPolicy::minimal()) {
//!     // ap.bssid prints as "02:00:00:00:00:00"; ap.ssid is None.
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod bssid;
mod error;
mod export;
mod inventory;
#[cfg(feature = "pseudonymize")]
mod pseudonym;
mod ssid;

pub use bssid::Bssid;
pub use error::Error;
pub use export::{BssidMask, ExportPolicy, ExportedAp, MaskedBssid, SsidExport, BSSID_BITS};
pub use inventory::{ApEntry, ApObservation, EvictionPolicy, Inventory, ObserveOutcome};
#[cfg(feature = "pseudonymize")]
pub use pseudonym::{PseudonymKey, PseudonymToken, Pseudonymizer, KEY_LEN, TOKEN_LEN};
pub use ssid::{Ssid, SSID_MAX_LEN};
