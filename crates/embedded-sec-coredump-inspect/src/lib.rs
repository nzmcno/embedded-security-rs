//! Inspector for **supplied** ESP-IDF core dump images.
//!
//! After a crash, an ESP-IDF application can write task stacks, registers and other RAM to a
//! flash partition or to the serial port. This crate takes such an image and reports whether a
//! dump is present, whether it is intact, what it contains, and what it would disclose to
//! someone who can read it. It does not return, print or copy the captured memory.
//!
//! **Experimental source.** Code and tests authored but not compiled or executed. ESP32
//! compatibility is a design target, not a verified claim. Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_coredump_inspect::{inspect, Context, DeviceStage, FlashProtection};
//!
//! let context = Context::new()
//!     .with_partition_size(0x1_0000)
//!     .with_flash_protection(FlashProtection::EncryptionDisabled)
//!     .with_device_stage(DeviceStage::Production);
//! let report = inspect(partition_bytes, &context)?;
//! if report.may_disclose() {
//!     for finding in report.findings.iter() {
//!         println!("[{:?}] {finding}", finding.severity());
//!     }
//! }
//! ```
//!
//! # What the checksum means
//!
//! CRC-32 and the unkeyed SHA-256 only detect damage. Anyone who can write the partition can
//! compute a matching value, so [`Integrity::Valid`] does not mean "authentic".
//!
//! # Sources
//!
//! Layouts and constants follow ESP-IDF v6.1.1 `components/espcoredump` and older releases as
//! listed in `docs/design.md`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod bytes;
mod chip;
mod context;
mod crc;
mod elf;
mod error;
mod finding;
mod header;
mod image;
mod inspect;
mod integrity;
mod memory;
mod note;
mod panic_reason;
mod segment;

pub use chip::{Architecture, ChipId};
pub use context::{Context, DeviceStage, FlashProtection};
pub use crc::crc32_le;
pub use elf::{CoreFileSummary, MAX_PROGRAM_HEADERS};
pub use error::Error;
pub use finding::{Finding, FindingIter, FindingList, Limit, Severity, MAX_FINDINGS};
pub use header::{ChecksumKind, DumpVersion, Header, LegacyCounts};
pub use inspect::{inspect, Posture, Report};
pub use integrity::{Integrity, NotCheckedReason};
pub use memory::{MemoryKind, MemorySummary, RegionTotal, MAX_OVERLAP_SEGMENTS};
pub use note::{AppHash, CrashedTask, NoteKind, NoteSummary, MAX_NOTES, MAX_TASKS};
pub use panic_reason::{panic_reason, PanicReason, MAX_PANIC_REASON_DISPLAY};
pub use segment::{segments, Segment, SegmentKind, SegmentRole, Segments};
