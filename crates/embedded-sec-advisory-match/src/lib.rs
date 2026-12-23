//! `embedded-sec-advisory-match`: offline, allocation-free matching of a package inventory
//! against advisory records modelled on the OSV schema.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The caller supplies both sides as borrowed records: the inventory
//! ([`PackageVersion`]) and the advisories ([`Advisory`]). Versions are compared with
//! SemVer 2.0.0 precedence ([`Version`]) and ranges are evaluated as described in the
//! "Evaluation" section of the OSV schema. Whenever an ordering is not implemented or the
//! data is malformed, the result is [`Verdict::Indeterminate`], never a guess.
//!
//! ```rust
//! use core::ops::ControlFlow;
//! use embedded_sec_advisory_match::{
//!     match_inventory, Advisory, Affected, Event, MatchConfig, Package, PackageVersion, Range,
//!     RangeType,
//! };
//!
//! const EVENTS: &[Event<'static>] = &[Event::Introduced("0"), Event::Fixed("1.0.2")];
//! const RANGES: &[Range<'static>] = &[Range::new(RangeType::Semver, EVENTS)];
//! const AFFECTED: &[Affected<'static>] =
//!     &[Affected::new(Package::new("crates.io", "demo"), RANGES, &[])];
//! const ADVISORIES: &[Advisory<'static>] = &[Advisory::new("TEST-0001", AFFECTED)];
//!
//! let inventory = [
//!     PackageVersion::new("crates.io", "demo", "1.0.1"),
//!     PackageVersion::new("crates.io", "other", "1.0.1"),
//! ];
//! let mut hint = None;
//! let summary = match_inventory(&inventory, ADVISORIES, &MatchConfig::new(), |finding| {
//!     hint = finding.fixed_hint();
//!     ControlFlow::Continue(())
//! });
//! assert_eq!(summary.affected, 1);
//! assert_eq!(hint, Some("1.0.2"));
//! assert!(summary.is_complete());
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod matcher;
mod range;
mod record;
mod semver;

pub use error::{Error, VersionError, VersionPart, WorkBudgetExhausted};
pub use matcher::{
    collect_findings, evaluate_advisory, match_inventory, Evidence, Finding, FindingBuffer,
    Indeterminate, IndeterminateReason, MatchConfig, Outcome, StopReason, Summary, Verdict,
    DEFAULT_SEMVER_ECOSYSTEMS, DEFAULT_WORK_BUDGET,
};
pub use range::{evaluate_semver_events, RangeHit, RangeVerdict, UpperBound};
pub use record::{
    Advisory, Affected, Event, Package, PackageVersion, Range, RangeType, INTRODUCED_ZERO,
    WILDCARD_NAME,
};
pub use semver::{Version, MAX_VERSION_LEN};
