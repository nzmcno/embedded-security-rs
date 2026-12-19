//! `embedded-sec-partition-inspect`: validation of supplied ESP-IDF binary partition
//! tables with typed findings.
//!
//! [`parse_table`] walks the 32-byte slots of a table (at most 0xC00 bytes) using the
//! ESP-IDF bootloader's acceptance rules and returns a borrowed [`PartitionTable`] whose
//! entries decode lazily into [`PartitionEntry`] values with typed [`PartitionType`] /
//! [`Subtype`] code points (unknown values preserved). [`inspect()`] evaluates the table
//! against an [`InspectPolicy`]: overlaps, alignment, flash size, reserved region,
//! duplicate or malformed labels, OTA layout (otadata presence/uniqueness/size,
//! duplicate OTA slots, multiple factory apps), flags and the MD5 record.
//!
//! For authorized, defensive analysis of tables you are permitted to inspect.
//! The MD5 record only detects accidental corruption.
//!
//! ```rust,ignore
//! use embedded_sec_partition_inspect::{inspect, parse_table, FindingList, InspectPolicy};
//!
//! let table = parse_table(bytes)?;
//! let policy = InspectPolicy::new().with_flash_size(4 * 1024 * 1024);
//! let mut findings = FindingList::<32>::new();
//! inspect(&table, &policy, table.unchecked_md5_status(), |f| {
//!     findings.push(f);
//! });
//! ```
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod entry;
mod error;
mod finding;
mod inspect;
mod table;
mod types;

pub use entry::{
    Label, LabelError, PartitionEntry, APP_OFFSET_ALIGN, ENTRY_LEN, ENTRY_MAGIC, FLAG_ENCRYPTED,
    FLAG_READONLY, LABEL_LEN, SECTOR_ALIGN,
};
pub use error::Error;
pub use finding::{Finding, FindingList, Severity};
pub use inspect::{inspect, InspectPolicy, DEFAULT_TABLE_OFFSET, OTADATA_SIZE, TABLE_SECTOR_LEN};
pub use table::{
    parse_table, Entries, Md5Status, PartitionTable, MAX_ENTRIES, MAX_TABLE_LEN, MD5_LEN,
    MD5_MAGIC,
};
pub use types::{
    AppSubtype, BootloaderSubtype, DataSubtype, PartitionTableSubtype, PartitionType, Subtype,
    OTA_APP_SLOTS,
};
