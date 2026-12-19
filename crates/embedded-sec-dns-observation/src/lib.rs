//! `embedded-sec-dns-observation`: bounded, allocation-free validation and
//! defensive analysis of supplied DNS messages (RFC 1035 wire format).
//!
//! The crate has two layers:
//!
//! - a **reader** ([`Message`], [`Header`], [`Name`], [`Record`], [`RData`])
//!   that validates the wire format lazily over a borrowed byte slice,
//!   rejecting compression-pointer loops and forward pointers, over-long
//!   labels (> 63) and names (> 255), section counts that exceed the data and
//!   rdata lengths that do not match the record type;
//! - an **analysis** layer ([`analyze`], [`Policy`], [`Report`]) that turns
//!   malformations and suspicious-but-legal patterns into typed
//!   [`Finding`]s using explicit policy thresholds.
//!
//! It is intended for authorized, receive-only analysis of DNS traffic that
//! the operator is permitted to inspect. It never sends or resolves anything.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_dns_observation::{analyze, Policy, FindingKind};
//!
//! let report = analyze::<16>(&bytes, &Policy::default());
//! for finding in report.findings() {
//!     // e.g. FindingKind::Malformed(Error::PointerLoop)
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analysis;
mod entropy;
mod error;
mod header;
mod message;
mod name;
mod record;
mod wire;

pub use analysis::{
    analyze, Direction, Finding, FindingKind, Policy, RcodeStats, Report, SectionCounts, Severity,
};
pub use entropy::{label_entropy_centibits, MAX_ENTROPY_INPUT};
pub use error::Error;
pub use header::{Flags, Header, Opcode, Rcode, HEADER_LEN};
pub use message::{Entries, Entry, Limits, Message, Section};
pub use name::{Labels, Name, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN};
pub use record::{
    Class, Edns, EdnsOption, EdnsOptions, Question, RData, Record, RecordType, Soa, TxtStrings,
};
