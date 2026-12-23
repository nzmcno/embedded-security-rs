//! `embedded-sec-nvs-inspect`: a `no_std`, read-only parser and auditor for **supplied**
//! bytes of an ESP-IDF NVS (Non-Volatile Storage) partition.
//!
//! It decodes page headers, the 2-bit entry state bitmap and item headers (namespace,
//! type, span, chunk index, key), verifies CRC32s, maps namespaces, accounts blob
//! chunks, summarises key counts per namespace and type, and reports typed findings:
//! CRC failures, invalid page states, unknown format versions, span overflows, orphan
//! or missing blob chunks, duplicate keys, undefined namespace indexes, a plaintext
//! (not NVS-encrypted) partition and well-known sensitive keys such as the Wi-Fi
//! driver's `nvs.net80211` / `sta.pswd`.
//!
//! **Item values are never exposed.** Public types carry type, size and chunk counts
//! only; the single value decoded is the namespace index stored in namespace-table
//! entries. Payload CRCs are checked internally and reported as a boolean. Entries
//! claimed by an inconsistent header may be value data, so they are withheld and only
//! counted ([`Finding::EntriesWithheld`]). Key names are metadata and are printed, but
//! they can be sensitive: use [`KeyRedaction`].
//!
//! Limit: the crate relies on item header CRCs to find where values lie. If a header is
//! lost (its CRC fails or it is marked erased), the entries of its value are examined as
//! possible headers, and one that happens to pass the 32-bit item CRC (chance 2^-32 for
//! unrelated data, or crafted by whoever wrote the value) is reported as an item.
//!
//! For authorized, defensive review of devices and images you are permitted to
//! examine. No decryption, no value extraction, no writing.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_nvs_inspect::{assess, parse_partition, summarize, AuditPolicy, FindingList, ItemRef, KeyRedaction};
//!
//! let partition = parse_partition(bytes)?;
//! let summary = summarize::<16>(&partition, 64);
//! let mut scratch = [ItemRef::EMPTY; 512];
//! let mut findings = FindingList::<32>::new();
//! let report = assess(&partition, &AuditPolicy::new(), &mut scratch, |f| { findings.push(f); });
//! for f in findings.iter() {
//!     println!("{:?} {}", f.severity(), f.display(KeyRedaction::LengthOnly));
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod assess;
mod bytes;
mod crc;
mod error;
mod finding;
mod item;
mod key;
mod key_partition;
mod page;
mod partition;
mod summary;

pub use assess::{
    assess, AuditPolicy, AuditReport, EncryptionPosture, ItemRef, SensitiveKeyRule,
    BUILTIN_SENSITIVE_KEYS, WIFI_NAMESPACE,
};
pub use crc::{crc32_le, nvs_crc32, NVS_CRC_SEED};
pub use error::Error;
pub use finding::{
    AnalysisLimit, Finding, FindingDisplay, FindingList, SensitiveCategory, Severity,
};
pub use item::{
    HeaderIssue, Item, ItemLocation, ItemType, ValueShape, CHUNK_ANY, MAX_BLOB_SIZE,
};
pub use key::{KeyDisplay, KeyIssue, KeyName, KeyRedaction, KEY_FIELD_LEN, MAX_KEY_LEN};
pub use key_partition::{assess_key_partition, KeyPartitionState, KEY_PARTITION_LEN};
pub use page::{
    Entries, EntryRecord, EntryState, FormatVersion, Page, PageHeader, PageState, ENTRY_COUNT,
    ENTRY_SIZE, PAGE_SIZE,
};
pub use partition::{parse_partition, Pages, Partition};
pub use summary::{summarize, NamespaceSummary, Summary, TypeCounts};
