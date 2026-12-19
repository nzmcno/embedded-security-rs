//! `embedded-sec-file-signatures`: bounded file type identification from
//! leading bytes ("magic numbers") with explicit confidence levels,
//! caller-extensible rule tables and an explicit `Unknown` result instead of
//! guesses.
//!
//! The built-in table ([`BUILTIN_RULES`]) is written independently from the
//! public format specifications cited per entry in `docs/design.md`; it is
//! **not** derived from libmagic's `magic` database or freedesktop
//! shared-mime-info data.
//!
//! A match is a *claim made by the leading bytes*, not proof of a valid file:
//! polyglot or crafted inputs can match any rule. Use downstream parsers to
//! validate.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_file_signatures::{identify, Confidence, Format, Identification};
//!
//! let header = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
//! match identify(header) {
//!     Identification::Identified(m) => {
//!         assert_eq!(m.format, Format::Png);
//!         assert_eq!(m.confidence, Confidence::High);
//!     }
//!     Identification::Unknown => unreachable!(),
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod builtin;
mod error;
mod identify;
mod rule;

pub use builtin::BUILTIN_RULES;
pub use error::Error;
pub use identify::{
    identify, validate_rules, Identification, Identifier, Match, Matches, RuleSource,
    DEFAULT_MAX_INSPECT,
};
pub use rule::{Confidence, Format, Pattern, Rule, Validator};
