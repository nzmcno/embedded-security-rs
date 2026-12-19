//! `embedded-sec-dhcp-observation`: bounded, allocation-free validation of
//! supplied DHCPv4 messages (RFC 2131 / RFC 2132) and defensive lease and
//! server findings.
//!
//! Layers:
//!
//! - **reader**: [`Message`] validates the fixed BOOTP header and magic cookie;
//!   [`Message::options`] iterates options across the `options`, `file` and
//!   `sname` fields honouring option overload; [`RawOption::view`] yields typed
//!   [`OptionView`]s with length validation.
//! - **analysis**: [`analyze`] reports malformed options, missing message
//!   type, lease timer inconsistencies (T1 ≥ T2, T2 ≥ lease), lease length
//!   versus policy, non-contiguous masks, routers outside the subnet, network
//!   or broadcast address offers, and servers / DNS servers outside caller
//!   allowlists; [`analyze_segment`] adds a bounded [`ServerTable`] to report
//!   multiple DHCP servers on a segment (the defensive rogue-DHCP check).
//!
//! Receive-only: the crate never builds or sends DHCP messages.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use core::net::Ipv4Addr;
//! use embedded_sec_dhcp_observation::{analyze_segment, Policy, ServerTable};
//!
//! const SERVERS: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 0, 2, 1)];
//! let mut policy = Policy::default();
//! policy.allowed_servers = &SERVERS;
//! let mut table = ServerTable::<8>::new();
//! let report = analyze_segment::<16, 8>(&udp_payload, &policy, &mut table, now_ms);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analysis;
mod error;
mod message;
mod options;
mod servers;
mod wire;

pub use analysis::{
    analyze, analyze_segment, is_contiguous_mask, Finding, FindingKind, Policy, Report, Severity,
};
pub use error::Error;
pub use message::{Limits, Message, Op, FIXED_HEADER_LEN, FLAG_BROADCAST, MAGIC_COOKIE, MIN_MESSAGE_LEN};
pub use options::{
    AddrIter, AddrList, Field, FieldStatus, MessageType, OpaqueBytes, OptionSummary, OptionView,
    Options, RawOption, INFINITE_LEASE, OPT_CLIENT_ID, OPT_DNS_SERVERS, OPT_DOMAIN_NAME, OPT_END,
    OPT_LEASE_TIME, OPT_MESSAGE_TYPE, OPT_OVERLOAD, OPT_PAD, OPT_PARAMETER_REQUEST_LIST,
    OPT_REBINDING_T2, OPT_RENEWAL_T1, OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK,
};
pub use servers::{ServerEntry, ServerObservation, ServerTable};
