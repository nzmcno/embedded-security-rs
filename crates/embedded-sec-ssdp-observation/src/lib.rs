//! `embedded-sec-ssdp-observation`: parse and validate supplied SSDP
//! discovery datagrams (UPnP Device Architecture 2.0, clause 1: HTTP-like
//! messages over UDP) and keep a bounded device inventory keyed by `USN`.
//!
//! The crate never sends M-SEARCH requests, never answers, and never fetches
//! `LOCATION` URLs; it analyzes bytes the caller supplies. Parsing is bounded
//! (message length, line length, header count) and allocation-free.
//! Validation reports typed findings: missing mandatory headers per message
//! type, `MAN`/`MX` problems, `max-age` outside policy, malformed `USN`,
//! duplicate headers, and `LOCATION` URLs that are invalid, too long or point
//! to IPv4 literals outside private ranges (policy-controlled).
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_ssdp_observation::{validate, DeviceInventory, ParseLimits, SsdpMessage, SsdpPolicy};
//!
//! let msg: SsdpMessage<'_, 32> = SsdpMessage::parse(datagram, &ParseLimits::new())?;
//! let report = validate(&msg, &SsdpPolicy::new(), |finding| log(finding));
//! let mut devices: DeviceInventory<16> = DeviceInventory::new();
//! devices.observe(&msg, now_ms);
//! devices.expire(now_ms);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
pub mod fields;
mod inventory;
mod message;
mod validate;

pub use error::{Error, FieldError};
pub use inventory::{
    BoundedBytes, Device, DeviceInventory, ObserveOutcome, LOCATION_CAP, SERVER_CAP, TYPE_CAP,
    USN_CAP,
};
pub use message::{
    Header, KnownHeader, MessageKind, Method, ParseLimits, SsdpMessage, StartLine,
};
pub use validate::{
    validate, Finding, FindingKind, Report, Severity, SsdpPolicy, MAX_BOOT_ID, MAX_CONFIG_ID,
};
