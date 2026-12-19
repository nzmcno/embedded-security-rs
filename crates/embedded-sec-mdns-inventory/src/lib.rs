//! `embedded-sec-mdns-inventory`: interpret supplied multicast DNS (RFC 6762)
//! and DNS-SD (RFC 6763) messages into a bounded, heap-free inventory of
//! announced service instances, with typed findings.
//!
//! The crate never sends or answers queries. It reads bytes the caller
//! supplies (for example from an authorized passive sensor or a synthetic
//! fixture), validates them with a bounded reader (compression-pointer loop
//! protection, jump limit, 255-octet name limit), extracts PTR/SRV/TXT/A/AAAA
//! data, honours the cache-flush and unicast-response bits, tracks TTL expiry
//! with caller-supplied time and applies goodbye (TTL 0) records.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_mdns_inventory::{Inventory, Message, MdnsPolicy};
//!
//! let watch: &[&[u8]] = &[&b"serial"[..]];
//! let policy = MdnsPolicy::new().with_txt_key_watchlist(watch);
//! let mut inventory: Inventory<16> = Inventory::new();
//! let msg = Message::parse(datagram)?;
//! inventory.observe(&msg, now_ms, &policy, |finding| report(finding));
//! inventory.expire(now_ms);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod finding;
mod inventory;
mod message;
mod name;
mod policy;
mod txt;

pub use error::Error;
pub use finding::{Finding, FindingClass, FindingKind, Location, Severity};
pub use inventory::{
    is_local_scope, HostAddress, Inventory, InventoryStats, ObserveSummary, ServiceInstance,
    ServiceTypeEntry, SrvInfo, HOST_NAME_CAP, INSTANCE_NAME_CAP, MAX_ADDRESSES,
    MAX_SERVICE_TYPES, SERVICE_TYPE_CAP,
};
pub use message::{
    Header, Message, Question, Questions, RData, Record, RecordType, Records, Section, Srv,
    HEADER_LEN, MDNS_MAX_MESSAGE_LEN,
};
pub use name::{BufLabels, Labels, Name, NameBuf, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, MAX_POINTER_JUMPS};
pub use policy::{MdnsPolicy, MAX_WATCHLIST};
pub use txt::{fnv1a64, Txt, TxtEntries, TxtEntry, TxtStrings, TxtValue};
