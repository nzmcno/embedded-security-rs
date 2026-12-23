//! `embedded-sec-wmbus-metadata`: how well is a Wireless M-Bus telegram
//! protected?
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The input is one frame that the caller's radio has already received and
//! decoded. The output is header metadata, a [`Protection`] value and
//! [`Findings`]. Nothing is received, sent or decrypted here, no key is
//! accepted, and consumption values are not decoded.
//!
//! - [`analyze`] reads one frame. The caller states the [`Framing`].
//! - [`Tracker`] compares frames of the same meter over time.
//!
//! ```rust
//! use embedded_sec_wmbus_metadata::{analyze, FindingCode, Framing, Protection};
//!
//! // Synthetic frame, CRCs already removed: security mode 0.
//! let frame = [
//!     0x0F, 0x44, 0x34, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, // link layer
//!     0x7A, 0x01, 0x00, 0x00, 0x00, // CI, access number, status, configuration
//!     0xAA, // one byte of data, in clear
//! ];
//! let report = analyze(&frame, Framing::CrcRemoved);
//! assert_eq!(report.protection, Protection::Clear);
//! assert!(report.findings.contains(FindingCode::ApplicationDataNotEncrypted));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod afl;
mod ell;
mod error;
mod finding;
mod framing;
mod link;
#[cfg(feature = "pseudonymize")]
mod pseudonym;
mod report;
mod tpl;
mod tracker;

pub use address::{DeviceType, LinkableNumber, Manufacturer, MeterAddress};
pub use afl::{AuthenticationLayer, AuthenticationType, FragmentPosition};
pub use ell::{CommunicationControl, ExtendedLink, LinkEncryption, SessionNumber};
pub use error::Error;
pub use finding::{Evidence, Finding, FindingClass, FindingCode, Findings, Severity, MAX_FINDINGS};
pub use framing::{crc16, probe_framing, CrcStatus, Framing};
pub use link::{ControlField, Direction, LinkHeader, MessageType};
#[cfg(feature = "pseudonymize")]
pub use pseudonym::{PseudonymKey, PseudonymToken, Pseudonymizer, KEY_LEN, TOKEN_LEN};
pub use report::{analyze, Authentication, EncryptedPart, Protection, Report, UnknownReason};
pub use tpl::{
    CiField, CiKind, ConfigurationField, Content, HeaderKind, MeterStatus, SecurityMode,
    TransportHeader,
};
pub use tracker::{
    IgnoredReason, MeterSlot, Observation, Outcome, Tracker, TrackerPolicy, DEFAULT_STILL_LIMIT,
};
