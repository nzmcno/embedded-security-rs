//! `embedded-sec-thread-dataset-audit`: finds configuration problems in a
//! Thread operational dataset that the owner of the network supplies, for
//! example the output of `ot-ctl dataset active -x`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # The secrets stay out
//!
//! A dataset contains the network key and the PSKc. The parser reads each of
//! them once, notes whether it is missing, all zero or equal to a published
//! example ([`SecretStatus`]), and keeps nothing else. No type of this crate
//! holds a secret, no function returns or hashes one, and none compares one with
//! a value from the caller.
//!
//! The input still contains both secrets and remains the caller's to protect.
//!
//! **This holds only while the TLV framing is intact.** If a type or length byte
//! is wrong or a byte is missing, by accident or by intent, bytes of a secret can
//! be read as any other element, even as the whole network name, and are then
//! returned and printed like that element. Treat the output for a dataset that
//! may be damaged or altered as if it contained the secrets.
//!
//! # Example
//!
//! ```
//! use embedded_sec_thread_dataset_audit::{
//!     audit_dataset_hex, FindingKind, Policy, MAX_FINDINGS,
//! };
//!
//! // Network key 00112233445566778899aabbccddeeff, an example that OpenThread
//! // and ESP-IDF publish, and nothing else.
//! let text = "051000112233445566778899aabbccddeeff";
//! let findings = audit_dataset_hex::<MAX_FINDINGS>(text, &Policy::active());
//!
//! assert!(findings.contains(FindingKind::NetworkKeyExample));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod channel;
mod dataset;
mod error;
mod name;
mod secret;
mod security_policy;
mod source;
#[cfg(test)]
mod test_support;
mod timestamp;

pub use audit::{
    audit_dataset, audit_dataset_bytes, audit_dataset_hex, DatasetKind, Finding, FindingKind,
    Findings, Policy, Severity, MAX_FINDINGS,
};
pub use channel::{Channel, ChannelMask};
pub use dataset::{
    parse_dataset, parse_dataset_hex, Dataset, UnknownTlv, MAX_DATASET_LEN, MAX_UNKNOWN_TLVS,
};
pub use error::{Element, Error};
pub use name::NetworkName;
pub use secret::SecretStatus;
pub use security_policy::SecurityPolicy;
pub use timestamp::Timestamp;
