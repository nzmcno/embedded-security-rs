//! `embedded-sec-service-inventory`: a bounded, `no_std` inventory of
//! network service metadata that the caller's own, explicitly authorized
//! tooling reported (address, transport, port, reported state, protocol
//! label, banner/product/version, TLS flag, first/last seen, source).
//!
//! Every record carries a mandatory [`AuthorizationRef`] (engagement/scope
//! id). The crate never probes, connects or scans; it records, merges,
//! queries, diffs and exports (JSON Lines via [`core::fmt::Write`], with
//! escaping and optional address prefix redaction).
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use core::net::{IpAddr, Ipv4Addr};
//! use embedded_sec_service_inventory::*;
//!
//! let auth = AuthorizationRef::new("ENG-2026-001")?;
//! let key = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), Transport::Tcp, 22)?;
//! let obs = Observation::new(key, PortState::Open, auth, 1_000, SourceId(1))
//!     .with_protocol(ProtocolLabel::new("ssh")?)
//!     .with_banner(b"SSH-2.0-Synthetic_1.0");
//! let mut inv: Inventory<32> = Inventory::with_scope(auth);
//! inv.observe(&obs)?;
//! let mut line = String::new();
//! write_jsonl(&mut line, &inv, &ExportOptions::redacted())?;
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod diff;
mod error;
mod export;
mod inventory;
mod record;
#[cfg(feature = "serde")]
mod serde_impl;
mod text;

pub use diff::{diff, DiffEntry, DiffKind, DiffSummary};
pub use error::Error;
pub use export::{
    redact_addr, write_json_string, write_jsonl, write_record, AddressRedaction, ExportOptions,
};
pub use inventory::{Inventory, ObserveOutcome, Query};
pub use record::{ChangeSet, Observation, PortState, ServiceKey, ServiceRecord, SourceId, Transport};
#[cfg(feature = "serde")]
pub use serde_impl::RedactedRecord;
pub use text::{
    is_label_byte, AuthorizationRef, BannerText, BoundedText, Label, ProductText, ProtocolLabel,
    VersionText, MAX_AUTHORIZATION_LEN, MAX_BANNER_LEN, MAX_PRODUCT_LEN, MAX_PROTOCOL_LABEL_LEN,
    MAX_VERSION_LEN,
};
