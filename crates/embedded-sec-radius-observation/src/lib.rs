//! `embedded-sec-radius-observation`: reads one RADIUS packet from bytes the
//! caller already has and reports weak configurations.
//!
//! **This crate sends nothing, takes no shared secret, verifies no authenticator
//! and recovers no password.** The input is traffic the operator is authorised
//! to see.
//!
//! ```rust
//! use embedded_sec_radius_observation::{assess, Context, Finding, Severity, Transport};
//!
//! // Access-Accept without any attribute, as it arrives in a UDP payload.
//! let mut payload = [0u8; 20];
//! payload[0] = 2;
//! payload[3] = 20;
//!
//! let context = Context::new().with_transport(Transport::Udp);
//! let mut worst = Severity::Info;
//! assess(&payload, &context, |finding: Finding| {
//!     println!("{} {:?}: {finding}", finding.code(), finding.severity());
//!     worst = worst.max(finding.severity());
//! });
//! // RADIUS-RESPONSE-NO-MA: open to CVE-2024-3596.
//! assert_eq!(worst, Severity::High);
//! ```
//!
//! # What the findings mean
//!
//! - **A finding is not an attack.** It shows a configuration that allows one.
//! - **A present Message-Authenticator is not enforcement.** Whether a server or
//!   client *requires* and checks the attribute cannot be seen in a packet. An
//!   attacker can remove it from a request. Look at the configuration too.
//! - **Unknown is not fine.** Unknown codes, types and vendors are reported, and
//!   an unknown transport is judged like UDP.
//! - **Requirement or opinion.** [`Finding::basis`] names the RFC and the section
//!   of the Internet-Draft behind a finding, or tells that it is this crate's own
//!   judgement. Severities always are.
//!
//! # Privacy
//!
//! No value of an attribute can be read through this crate: no names, addresses,
//! passwords or keys. [`Summary`] and [`Finding`] hold presence, counts, lengths
//! and numbers of types and vendors. This relies on a sender that follows the
//! RFCs and on intact framing: if a length byte is damaged and the packet can
//! still be split, bytes of a value can be taken for type or vendor numbers. The
//! README lists the other cases.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod context;
mod error;
mod finding;
mod identity;
mod packet;
mod summary;

pub use assess::{assess, evaluate};
pub use context::{Context, Direction, Exposure, Ports, Protection, Transport};
pub use error::Error;
pub use finding::{Basis, Finding, Item, Method, Severity, DRAFT};
pub use identity::Identity;
pub use packet::{Attribute, AttributeId, Attributes, Code, Packet, HEADER_LEN, MAX_STANDARD_LEN};
pub use summary::{
    Identifiers, Keys, MessageAuthenticator, Methods, Summary, Tally, VendorTally,
};
