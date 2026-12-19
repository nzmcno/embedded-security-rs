//! `embedded-sec-snmp-metadata`: read-only, allocation-free extraction of
//! security-relevant metadata from supplied SNMP messages (v1, v2c, v3), plus
//! policy findings and bounded counters.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Layers
//!
//! - [`ber`]: a bounded reader for the X.690 BER subset SNMP uses (definite
//!   lengths, ≤ 4 length octets, depth limit, minimal INTEGERs).
//! - [`Message::parse`]: SNMP framing → [`Message`] metadata view. The
//!   v1/v2c community string is **never stored**: only its length and
//!   whether it equals a caller-supplied known-default string (compared in
//!   constant time with `subtle`).
//! - [`evaluate`] / [`assess`]: explicit [`Policy`] → [`Findings`].
//! - [`Tally`]: saturating counters across messages (error-status
//!   distribution, versions, security levels).
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_snmp_metadata::{assess, Limits, ParseOptions, Policy};
//!
//! const DEFAULTS: &[&[u8]] = &[b"public", b"private"];
//! let options = ParseOptions::new(Limits::DEFAULT).with_known_default_communities(DEFAULTS);
//! let findings = assess(datagram, &options, &Policy::DEFAULT);
//! for finding in findings.iter() {
//!     // finding.code(), finding.severity(), Display
//! }
//! ```
//!
//! Authorized, defensive, receive-only use: this crate never sends SNMP,
//! never verifies or decrypts SNMPv3 and never recovers credentials.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analysis;
pub mod ber;
mod community;
mod error;
mod message;
mod oid;
mod pdu;
mod tally;
mod varbind;

pub use analysis::{assess, evaluate, Finding, Findings, Policy, Severity, MAX_FINDINGS};
pub use error::Error;
pub use message::{
    CommunityInfo, EngineId, EngineIdFormat, Limits, Message, MsgFlags, ParseOptions,
    ScopedPduInfo, SecurityLevel, SecurityModel, UsmInfo, V3Info, Version,
};
pub use oid::{Arcs, Oid};
pub use pdu::{ErrorStatus, GenericTrap, Pdu, PduFields, PduType};
pub use tally::Tally;
pub use varbind::{Value, VarBind, VarBindList, VarBinds};
