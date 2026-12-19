//! `embedded-sec-coap-policy`: bounded, allocation-free validation of supplied
//! CoAP (RFC 7252) messages, including Observe (RFC 7641), block-wise transfer
//! (RFC 7959) and OSCORE option presence (RFC 8613), with policy findings for
//! authorized defensive assessment.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Layers
//!
//! 1. **Parsing** — [`parse_message`] returns a borrowed [`Message`]; message
//!    format errors (RFC 7252 §3) are [`Error`]s. [`parse_options`] iterates an
//!    options region; [`OptionKind`] and [`OptionKind::definition`] describe the
//!    registered options; [`is_critical`], [`is_unsafe`], [`is_no_cache_key`]
//!    derive option properties from the number (§5.4.6).
//! 2. **Validation** — [`validate_message`] / [`validate_message_with_policy`]:
//!    rule violations (unknown critical options, repeats, lengths, Block SZX 7,
//!    Empty/RST/ACK/NON semantics). Repeated or wrong-length *elective* options
//!    are ignored as RFC 7252 §5.4.3/§5.4.5 require and noted at Info level
//!    unless [`CoapPolicy::strict_elective_options`] is set.
//! 3. **Policy** — [`assess_message`] with caller metadata ([`MessageContext`])
//!    and an explicit [`CoapPolicy`]; [`CoapMonitor`] adds counters and Observe
//!    registration accounting.
//!
//! CoAP over TCP/TLS/WebSockets (RFC 8323) is out of scope.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_coap_policy::{CoapMonitor, CoapPolicy, Findings, MessageContext};
//!
//! let policy = CoapPolicy::new().with_required_oscore(true);
//! let mut monitor = CoapMonitor::new();
//! let mut findings: Findings<16> = Findings::new();
//! // CON GET /temp, no OSCORE option.
//! let datagram = [0x40, 0x01, 0x12, 0x34, 0xB4, b't', b'e', b'm', b'p'];
//! monitor.inspect(&datagram, &MessageContext::new(false), &policy, &mut findings)?;
//! // findings contains FindingKind::MissingOscore
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod error;
mod finding;
mod header;
mod message;
mod monitor;
mod option;
mod policy;
mod validate;

pub use error::Error;
pub use finding::{Finding, FindingKind, Findings, Severity, Violation};
pub use header::{Code, CodeKind, Header, MessageType, Method};
pub use message::{parse_message, Message};
pub use monitor::{CoapMonitor, Counters};
pub use option::{
    decode_uint, is_critical, is_no_cache_key, is_reserved_option_number, is_unsafe, parse_options,
    BlockValue, CoapOption, OptionDefinition, OptionKind, Options, ValueFormat,
};
pub use policy::{
    assess_message, CoapPolicy, MessageContext, DEFAULT_MAX_BLOCK_SIZE,
    DEFAULT_MAX_OBSERVE_REGISTRATIONS,
};
pub use validate::{validate_message, validate_message_with_policy};
