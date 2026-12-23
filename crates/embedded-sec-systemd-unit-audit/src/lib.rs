//! `embedded-sec-systemd-unit-audit`: finds shells without a login, automatic
//! logins, clear text services, open sockets and cancelled protections in a systemd
//! service or socket unit that the developer of an embedded Linux image supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate gets the text of a unit and of its drop-in files as bytes. It opens
//! no files, starts nothing and contacts nobody. The rules are those of the manual
//! pages of systemd 263.
//!
//! # No text in findings
//!
//! Unit files can contain passwords and names. Findings carry a kind, the position
//! of the file and a line number, but **no text from the files**.
//!
//! # What an empty report means
//!
//! It means that none of these checks found anything, not that the unit is safe.
//! One unit says nothing about the others, and nothing about generators, links in
//! `.wants` directories and the kernel command line, which can start more.
//!
//! # Example
//!
//! ```
//! use embedded_sec_systemd_unit_audit::{
//!     audit_unit, Activation, FindingKind, ImagePurpose, Protection, ProtectionState, Severity,
//!     Unit, UnitKind,
//! };
//!
//! // The unit, then its drop-in files in the order in which systemd applies them.
//! let files: [&[u8]; 2] = [
//!     b"[Service]\nExecStart=/usr/bin/gateway\nNoNewPrivileges=yes\n",
//!     b"[Service]\nExecStart=\nExecStart=/bin/sh\nStandardInput=tty\nNoNewPrivileges=no\n",
//! ];
//! let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
//! let report = audit_unit::<32>(&unit, ImagePurpose::Release);
//!
//! assert_eq!(report.highest_severity(), Some(Severity::High));
//! assert!(report.iter().any(|finding| {
//!     finding.kind == FindingKind::ConsoleShell
//!         && finding.file == Some(1)
//!         && finding.line == Some(3)
//! }));
//! assert_eq!(
//!     report.protections().state(Protection::NoNewPrivileges),
//!     ProtectionState::Cancelled
//! );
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
mod exec;
mod finding;
mod input;
mod listen;
mod program;
mod protection;
mod secret;
mod syntax;
mod wrapper;

pub use audit::{audit_unit, visit_findings};
pub use finding::{ClearTextService, Finding, FindingKind, IpVersions, Report, Severity};
pub use input::{
    Activation, ImagePurpose, Unit, UnitKind, MAX_FILES, MAX_FILE_LEN, MAX_LINES, MAX_LINE_LEN,
};
pub use protection::{Protection, ProtectionState, Protections};
