//! `embedded-sec-ble-pairing-audit`: analyzes caller-supplied Bluetooth LE
//! Security Manager Protocol (SMP) PDUs — from an authorized sniffer capture
//! or HCI log of the operator's own devices — and reports the negotiated
//! pairing security: legacy vs LE Secure Connections, association model,
//! effective key size, bonding, MITM protection, CTKD, distributed key kinds,
//! failure reason and the resulting LE security mode 1 level, plus typed
//! policy findings with stable codes.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Key material is never handled
//!
//! Only Pairing Request/Response (0x01/0x02), Pairing Failed (0x05), Security
//! Request (0x0B) and Keypress Notification (0x0E) are decoded. Confirm,
//! Random, Encryption/Central/Identity/Identity Address/Signing Information,
//! Public Key and DHKey Check PDUs become [`SmpPdu::Withheld`] (command kind
//! and length only). There is no accessor for their data: the audit does not
//! need it, retaining it would make the crate a key-recovery building block,
//! and bytes never copied cannot leak through `Debug`, logs or exports.
//!
//! The crate performs no Bluetooth I/O.
//!
//! ```rust
//! use embedded_sec_ble_pairing_audit::{
//!     assess, Direction, Findings, PairingSession, Policy, SecurityLevel,
//! };
//!
//! let mut session = PairingSession::new();
//! // Synthetic Pairing Request: NoInputNoOutput, no OOB, Bonding, 16, Enc|Id|Sign.
//! session.feed_bytes(Direction::InitiatorToResponder, &[0x01, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07])?;
//! // Synthetic Pairing Response with the same parameters.
//! session.feed_bytes(Direction::ResponderToInitiator, &[0x02, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07])?;
//!
//! let summary = session.summary();
//! let mut findings = Findings::<16>::new();
//! let result = assess(&summary, &Policy::new(), &mut findings);
//! // LE legacy pairing + Just Works: unauthenticated, level 2.
//! assert_eq!(result.security_level, Some(SecurityLevel::Level2));
//! assert!(findings.find_code("SMP-LEGACY-PAIRING").is_some());
//! assert!(findings.find_code("SMP-JUST-WORKS").is_some());
//! assert!(findings.find_code("SMP-LEVEL-BELOW-POLICY").is_some());
//! # Ok::<(), embedded_sec_ble_pairing_audit::Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod error;
mod model;
mod pdu;
mod policy;
mod session;

pub use assess::{assess, Assessment, Finding, FindingKind, Findings, ReservedField, Severity};
pub use error::Error;
pub use model::{
    is_valid_key_size, map_io_capabilities, select_association_model, AssociationModel,
    KeyAuthentication, PairingMethod, PasskeyRoles, SecurityLevel, MAX_KEY_SIZE, MIN_KEY_SIZE,
};
pub use pdu::{
    parse_pdu, AuthReq, BondingFlags, Command, FailureReason, IoCapability, KeyDistribution,
    KeypressType, OobDataFlag, PairingFeatures, SmpPdu,
};
pub use policy::Policy;
pub use session::{
    Anomalies, Anomaly, Ctkd, Direction, Failure, Outcome, PairingSession, PairingSummary, Role,
};
