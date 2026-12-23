//! Describes a supplied Bluetooth Mesh provisioning exchange and reports how
//! well it was protected.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! Input is the unprovisioned device beacon and the reassembled provisioning
//! PDUs with their direction, for example from the log of the owner's own
//! provisioner. The crate has no radio, sends nothing, and calculates no
//! keys, confirmations or AuthValues.
//!
//! # Withheld values
//!
//! Public Key, Confirmation, Random and Data become [`Pdu::Withheld`]: type
//! and length. A [`ProvisioningSession`] keeps public keys, confirmations and
//! randoms in private memory, only to see whether two of them are equal.
//!
//! # Example
//!
//! ```rust
//! use embedded_sec_ble_mesh_provisioning_audit::{
//!     assess, Direction, Findings, Policy, Protection, ProvisioningSession, Weakness,
//! };
//!
//! let mut session = ProvisioningSession::new();
//! // Invite, no attention timer.
//! session.feed_bytes(Direction::ProvisionerToDevice, &[0x00, 0])?;
//! // Capabilities: one element, both algorithms, no OOB at all.
//! session.feed_bytes(
//!     Direction::DeviceToProvisioner,
//!     &[0x01, 1, 0x00, 0x03, 0, 0, 0, 0, 0, 0, 0, 0],
//! )?;
//! // Start: HMAC-SHA256, public key in band, no OOB.
//! session.feed_bytes(Direction::ProvisionerToDevice, &[0x02, 1, 0, 0, 0, 0])?;
//!
//! let mut findings = Findings::<32>::new();
//! let result = assess(&session.summary(), &Policy::new(), &mut findings);
//! assert_eq!(
//!     result.protection,
//!     Protection::NotProtected(Weakness::NoAuthentication)
//! );
//! assert!(findings.find_code("MESH-NO-OOB-AUTH").is_some());
//! # Ok::<(), embedded_sec_ble_mesh_provisioning_audit::Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod beacon;
mod error;
mod pdu;
mod policy;
mod protection;
mod session;
mod value;

pub use assess::{
    assess, Assessment, CapabilityConflict, Field, Finding, FindingKind, Findings, Severity,
};
pub use beacon::{OobInformation, OobSource, UnprovisionedBeacon};
pub use error::Error;
pub use pdu::{parse_pdu, Capabilities, Pdu, PduType, Start};
pub use policy::Policy;
pub use protection::{Protection, UnknownReason, Weakness};
pub use session::{
    Anomalies, Anomaly, Comparison, Direction, ExchangedValue, ExchangedValues, Outcome,
    ProvisioningSession, Role, Step, Steps, Summary,
};
pub use value::{
    Algorithm, Algorithms, AuthMethod, EntropyEstimate, FailureReason, InputAction, InputActions,
    OobTypes, OutputAction, OutputActions, PublicKeyChoice, PublicKeyTypes, RecordId, RecordStatus,
};
