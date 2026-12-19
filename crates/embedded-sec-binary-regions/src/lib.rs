//! `embedded-sec-binary-regions`: read-only region and offset validation for
//! binary images (firmware images, flash dumps, container payloads).
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! What it offers, without allocation or `unsafe`:
//!
//! - [`Region`]: a half-open `u64` byte range with overflow-checked
//!   construction, containment, overlap, adjacency and alignment helpers;
//! - [`slice_range`] / [`Region::slice`]: borrow region bytes from an image
//!   with checked `u64` → `usize` conversion (important on 32-bit targets
//!   such as Xtensa, where offsets above 4 GiB are not addressable);
//! - [`validate_regions`]: check a caller-supplied region list against an
//!   image length (out-of-bounds, overlaps, gaps, alignment, order) into a
//!   bounded findings buffer;
//! - [`RegionMap`]: const-generic sorted map of non-overlapping regions with
//!   binary-search lookup;
//! - [`FillRunScanner`] / [`scan_fill_runs`]: streaming detection of runs of
//!   a fill byte (`0xFF` erased flash, `0x00` padding).
//!
//! ```rust
//! use embedded_sec_binary_regions::{
//!     validate_regions, Finding, Region, RegionKind, ValidationPolicy,
//! };
//!
//! let regions = [
//!     Region::new(0x000, 0x020, RegionKind::Header).unwrap(),
//!     Region::new(0x020, 0x7E0, RegionKind::Code).unwrap(),
//!     Region::new(0x900, 0x800, RegionKind::Data).unwrap(),
//! ];
//! let mut findings = [Finding::Empty { index: 0 }; 8];
//! let summary =
//!     validate_regions(&regions, 0x1000, &ValidationPolicy::strict(), &mut findings).unwrap();
//! assert_eq!(summary.written, 2); // data region out of bounds + gap at 0x800
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod label;
mod map;
mod region;
mod runs;
mod validate;

pub use error::Error;
pub use label::{Label, RegionKind};
pub use map::RegionMap;
pub use region::{slice_range, Region};
pub use runs::{scan_fill_runs, FillRunScanner, RegionSink, RunScanSummary};
pub use validate::{
    validate_regions, Finding, ValidationPolicy, ValidationSummary, DEFAULT_MAX_REGIONS,
};
