//! `embedded-sec-capture-redaction`: in-place, header-aware removal of
//! identifiers and payloads from captured frames before export.
//!
//! A [`Redactor`] walks Ethernet II (+802.1Q/802.1ad), ARP, IPv4, IPv6
//! (+Hop-by-Hop/Fragment), TCP and UDP headers, and IEEE 802.11 MAC headers
//! (optionally behind radiotap, with LLC/SNAP into IP), all hand-written with
//! bounded checked access over a caller-owned `&mut [u8]`. Per a caller-supplied
//! [`RedactionPolicy`] it:
//!
//! - masks MAC addresses (zero, keep OUI, optionally keep the I/G and U/L bits),
//! - masks IPv4/IPv6 addresses to a prefix length,
//! - optionally replaces addresses with keyed pseudonyms (HMAC-SHA256 via
//!   RustCrypto, feature `pseudonymize`),
//! - keeps, zeroes or truncates payloads after the last recognised header,
//! - handles anything it cannot classify with a conservative fallback
//!   (truncate, zero or drop — never keep), and
//! - optionally recomputes the IPv4 header checksum and zeroes UDP-over-IPv4
//!   checksums.
//!
//! It never panics on short or malformed frames and returns a
//! [`RedactionReport`] describing what changed.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_capture_redaction::{RedactionPolicy, Redactor, PayloadAction};
//!
//! let mut policy = RedactionPolicy::network_prefixes();
//! policy.payload = PayloadAction::Zero;
//! let report = Redactor::new(policy).ethernet(&mut frame);
//! let redacted = &frame[..report.new_len];
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod checksum;
mod mask;
mod policy;
mod pseudonym;
mod redactor;
mod report;
mod walk;

pub use checksum::ipv4_header_checksum;
pub use policy::{FallbackAction, IpAction, MacAction, PayloadAction, RedactionPolicy};
#[cfg(feature = "pseudonymize")]
pub use pseudonym::{PseudonymKey, KEY_LEN};
pub use redactor::Redactor;
pub use report::{Layer, RedactionReport, Unparsed, UnparsedReason};
pub use walk::{MAX_IPV6_EXTENSION_HEADERS, MAX_VLAN_TAGS};
