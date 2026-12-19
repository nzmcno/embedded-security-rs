//! `embedded-sec-hid-descriptor-inspect`: read-only, bounded interpretation of
//! HID report descriptors supplied by the caller, producing a compact summary
//! and typed findings for defensive review.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Layers
//!
//! 1. [`items`] — lazy, fused tokenizer over short and long items
//!    (HID 1.11 §6.2.2.2–§6.2.2.3) yielding borrowed [`Item`]s.
//! 2. [`inspect()`] — a bounded interpreter (global state with a fixed-depth
//!    Push/Pop stack, local usages, collection nesting counter, per-report bit
//!    totals with checked arithmetic) producing a [`Summary`] and writing
//!    [`Finding`]s into a bounded [`Findings`] sink.
//!
//! Nothing here decodes report *data*, generates descriptors or talks to a
//! device.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_hid_descriptor_inspect::{inspect, Findings, Limits, Summary};
//!
//! let mut findings: Findings<16> = Findings::new();
//! let summary: Summary<16, 4> = inspect(report_descriptor, &Limits::new(), &mut findings);
//! if summary.has_keyboard() {
//!     // compare against the expected device function
//! }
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
mod inspect;
mod item;
mod report;
mod usage;

pub use error::Error;
pub use finding::{Finding, FindingKind, Findings, Severity};
pub use inspect::{inspect, Limits, Summary, GLOBAL_STACK_DEPTH};
pub use item::{
    items, GlobalTag, Item, ItemKind, ItemType, Items, LocalTag, LongItem, MainTag, ShortItem,
    LONG_ITEM_PREFIX,
};
pub use report::{ReportKind, ReportTotals};
pub use usage::{
    ApplicationKind, Usage, PAGE_CONSUMER, PAGE_DIGITIZERS, PAGE_GENERIC_DESKTOP, PAGE_KEYBOARD,
    PAGE_VENDOR_FIRST,
};
