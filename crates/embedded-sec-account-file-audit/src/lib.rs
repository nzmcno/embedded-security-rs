//! `embedded-sec-account-file-audit`: finds problem accounts in the `passwd`,
//! `shadow` and `group` files of an embedded Linux image that the manufacturer
//! or the owner of the device supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Not a password tool
//!
//! A password field is reduced to its state while its line is parsed: empty,
//! closed, locked, a hash of a known scheme, or not recognised. The text is not
//! kept. The crate takes no password as input, computes and compares no hash,
//! and does not report that two accounts share one.
//!
//! Findings carry a kind, a file and a line number, but **no text from the
//! files**, not even the account name. This holds for damaged files too, where a
//! hash may stand in the place of a name.
//!
//! The input still contains the hashes and remains the caller's to protect.
//!
//! # Example
//!
//! ```
//! use embedded_sec_account_file_audit::{
//!     audit_account_files, AccountFiles, FileInput, FileOrigin, FindingKind,
//! };
//!
//! let files = AccountFiles::new(
//!     FileInput::Supplied(b"root:x:0:0:root:/root:/bin/sh\ntest::0:0::/:/bin/sh\n"),
//!     FileInput::Supplied(b"root:*:::::::\n"),
//!     FileInput::Supplied(b"root:x:0:\n"),
//! );
//! let report = audit_account_files::<16>(&files, FileOrigin::ReleasedImage);
//!
//! assert!(report.contains(FindingKind::EmptyPassword));
//! assert!(report.contains(FindingKind::Uid0NotRoot));
//! assert!(report.iter().all(|finding| finding.line == Some(2)));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod finding;
mod input;
mod password;
mod record;

pub use audit::{audit_account_files, visit_findings};
pub use finding::{Finding, FindingKind, Report, Severity};
pub use input::{
    AccountFile, AccountFiles, FileInput, FileOrigin, MAX_FILE_LEN, MAX_LINES,
};
pub use password::HashScheme;
