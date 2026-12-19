//! `embedded-sec-ble-gatt-audit`: evaluates caller-supplied Bluetooth LE GATT
//! metadata (service/characteristic UUIDs, the characteristic properties
//! octet and per-attribute security requirements) against an explicit
//! caller policy, producing typed findings with severities in a bounded
//! buffer.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate performs no Bluetooth I/O and contains no vendor UUID lists or
//! vendor claims: which characteristics are sensitive and which services need
//! review is entirely the caller's [`Policy`]. Intended for authorized
//! reviews of devices the operator is permitted to assess.
//!
//! ```rust
//! use embedded_sec_ble_gatt_audit::{
//!     audit, Characteristic, Findings, Policy, Properties, SecurityRequirement, Severity, Uuid,
//! };
//!
//! // Synthetic 128-bit UUIDs.
//! let service = Uuid::Uuid128(0x0000_AA00_0000_4000_8000_0000_0000_0001);
//! let secret = Uuid::Uuid128(0x0000_AA01_0000_4000_8000_0000_0000_0001);
//! let sensitive = [secret];
//! let policy = Policy::new().with_sensitive_characteristics(&sensitive);
//!
//! let chars = [Characteristic::new(
//!     service,
//!     secret,
//!     Properties::from_bits(Properties::READ | Properties::WRITE),
//! )
//! .with_read(SecurityRequirement::new().with_encryption(true))];
//!
//! let mut findings = Findings::<8>::new();
//! let summary = audit(&[service], &chars, &policy, &mut findings);
//! // Writes need no encryption (High); reads are encrypted but not
//! // authenticated (Medium) and give no key size (Info).
//! assert_eq!(summary.max_severity, Some(Severity::High));
//! assert_eq!(findings.len(), 3);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod model;
mod policy;

pub use audit::{
    audit, Access, AuditSummary, Finding, FindingKind, Findings, Severity, MAX_VALID_KEY_SIZE,
    MIN_VALID_KEY_SIZE,
};
pub use model::{Characteristic, Properties, SecurityRequirement, Uuid, BLUETOOTH_BASE_UUID};
pub use policy::Policy;
