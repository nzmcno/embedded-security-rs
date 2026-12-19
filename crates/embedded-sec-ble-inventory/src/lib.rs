//! `embedded-sec-ble-inventory`: a fixed-capacity, allocation-free table of
//! Bluetooth LE devices observed during an authorized, receive-only
//! assessment.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! Entries are keyed by (address, address type). Each entry keeps first/last
//! seen times supplied by the caller, an observation count, RSSI
//! min/max/last and an optional bounded advertised name. Random address
//! sub-types (static, resolvable private, non-resolvable private) are derived
//! from the two most significant address bits (Core Spec Vol 6 Part B §1.3).
//!
//! **Privacy and RPAs.** Resolvable private addresses rotate, so one physical
//! device can appear as several entries. Resolving them needs the peer's
//! Identity Resolving Key and is explicitly out of scope. Addresses and names
//! are treated as personal data: `Debug` output redacts them.
//!
//! ```rust
//! use embedded_sec_ble_inventory::{
//!     AddressKind, AddressType, BdAddr, EvictionPolicy, Inventory, Observation,
//! };
//!
//! let mut inv = Inventory::<16>::new(EvictionPolicy::EvictPrivateFirst);
//! // Synthetic random static address C0:00:00:00:00:01.
//! let addr = BdAddr::from_be_bytes([0xC0, 0, 0, 0, 0, 0x01]);
//! let obs = Observation::new(addr, AddressType::Random, 1_000).with_rssi(-60);
//! inv.observe(&obs).unwrap();
//! let entry = inv.iter().next().unwrap();
//! assert_eq!(entry.kind(), AddressKind::RandomStatic);
//! assert_eq!(inv.expire(100_000, 30_000), 1);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod error;
mod inventory;

pub use address::{AddressKind, AddressType, BdAddr};
pub use error::InventoryError;
pub use inventory::{
    DeviceKey, Entry, EvictionPolicy, Inventory, KindCounts, Name, Observation, ObserveOutcome,
    RssiStats, Stats, MAX_NAME_LEN, RSSI_NOT_AVAILABLE,
};
