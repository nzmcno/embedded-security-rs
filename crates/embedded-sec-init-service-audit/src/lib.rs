//! `embedded-sec-init-service-audit`: finds shells without a login, automatic
//! logins and clear text services in the `inittab` and `inetd.conf` of an embedded
//! Linux image that the developer of the image supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate gets the text of the two files as bytes. It opens no files, starts
//! nothing and contacts nobody. `inittab` is read in the form of BusyBox init.
//!
//! # No text in findings
//!
//! Command lines can contain passwords and names. Findings carry a kind, a file
//! and a line number, but **no text from the files**.
//!
//! # What an empty report means
//!
//! It means that none of these checks found anything, not that the image is safe.
//! Scripts are reported, but not read. systemd, procd, runit and scripts under
//! `init.d` are not covered.
//!
//! # Example
//!
//! ```
//! use embedded_sec_init_service_audit::{
//!     audit_init_files, FileInput, FindingKind, ImagePurpose, InitFiles, Severity,
//! };
//!
//! let files = InitFiles::new(
//!     FileInput::Supplied(b"::sysinit:/etc/init.d/rcS\nttyS0::askfirst:-/bin/sh\n"),
//!     FileInput::Absent,
//! );
//! let report = audit_init_files::<16>(&files, ImagePurpose::Release);
//!
//! assert_eq!(report.highest_severity(), Some(Severity::High));
//! assert!(report.iter().any(|finding| {
//!     finding.kind == FindingKind::ConsoleShell { ask_first: true } && finding.line == Some(2)
//! }));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod command;
mod finding;
mod inetd;
mod input;
mod inittab;
mod program;
mod wrapper;

pub use audit::{audit_init_files, visit_findings};
pub use finding::{ClearTextService, Finding, FindingKind, Report, Severity};
pub use input::{
    FileInput, ImagePurpose, InitFile, InitFiles, MAX_FILE_LEN, MAX_LINES, MAX_LINE_LEN,
};
