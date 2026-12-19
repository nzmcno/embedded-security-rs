//! `embedded-sec-signature-match`: bounded, streaming matching of wildcard
//! byte patterns against caller-supplied **benign** rules.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! **Not YARA-compatible.** This is a tiny YARA-*inspired* subset: hex byte
//! patterns with `??` and nibble wildcards (`4?`, `?D`), per-pattern offset
//! constraints (`at`, `within`), and `All` / `Any` / `AtLeast(n)` conditions.
//! There are no text strings, regular expressions, jumps, alternatives,
//! modules, rule files or condition expressions. Intended use: detecting
//! known benign markers (vendor magics, license headers, configuration block
//! signatures) in authorized artifacts. It makes no malware-detection claims.
//!
//! - [`PatternBuf::parse`] (`const fn`) / [`parse_hex_into`]: strict hex
//!   syntax into fixed buffers.
//! - [`Scanner`]: streaming over arbitrary chunks with a `CARRY`-byte carry
//!   buffer so matches spanning chunk boundaries are found; one first-match
//!   offset per pattern; explicit work budget with [`FeedStatus::BudgetExhausted`]
//!   and [`Verdict::Inconclusive`].
//!
//! ```rust
//! use embedded_sec_signature_match::{Condition, Pattern, PatternBuf, Rule, Scanner, Verdict};
//!
//! let magic = PatternBuf::<4>::parse("4D 5A ?? 00").unwrap();
//! let patterns = [Pattern::new(magic.as_slice()).at(0)];
//! let rules = [Rule::new(1, &patterns, Condition::All)];
//! let mut scanner = Scanner::<4, 3>::new(&rules, 1 << 20).unwrap();
//! scanner.feed(&[0x4D, 0x5A]).unwrap();      // match spans two chunks
//! scanner.feed(&[0x90, 0x00, 0xFF]).unwrap();
//! scanner.finish();
//! assert_eq!(scanner.verdict(0), Some(Verdict::Matched));
//! assert_eq!(scanner.first_match(0, 0), Some(0));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod pattern;
mod rule;
mod scanner;

pub use error::{Error, ParseError};
pub use pattern::{parse_hex_into, OffsetConstraint, Pattern, PatternBuf, PatternByte};
pub use rule::{Condition, Rule};
pub use scanner::{FeedStatus, RuleResult, RuleResults, ScanSummary, Scanner, Verdict};
