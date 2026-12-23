//! `embedded-sec-nfs-exports-audit`: judges the texts with which an embedded Linux
//! device shares directories by NFS: `/etc/exports`, the files of `/etc/exports.d/`
//! and `nfs.conf`. The owner of the device supplies them.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and has no contact with a server. Findings name options,
//! settings, files by their index, and lines. They never contain text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_nfs_exports_audit::{audit_exports, FindingKind, Findings, Severity};
//!
//! // The blank before the bracket gives the options to everybody.
//! let text = b"/srv/data 192.168.1.10 (rw,sync)\n";
//! let findings: Findings<32> = audit_exports(text);
//!
//! assert!(findings.contains(FindingKind::BlankBeforeBracket));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod client;
mod conf;
mod exports;
mod finding;
mod input;
mod item;
mod options;
mod path;
mod text;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use input::{Setup, SourceFile, Version};
pub use item::Item;

/// Audits the text of one `/etc/exports`, without any further knowledge.
///
/// The version of nfs-utils and `nfs.conf` are then unknown, which gives more
/// findings. At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit_exports<const N: usize>(text: &[u8]) -> Findings<N> {
    audit_files(&[SourceFile::exports("", text)], &Setup::new())
}

/// Audits all files of one device together.
///
/// Supply them in the order in which the programs read them: `/etc/exports`, then
/// `/etc/exports.d/*.exports`; `/usr/etc/nfs.conf`, `/usr/etc/nfs.conf.d/*.conf`,
/// `/etc/nfs.conf`, `/etc/nfs.conf.d/*.conf`. In `nfs.conf`, a later file wins. At
/// most 64 files are read.
#[must_use]
pub fn audit_files<const N: usize>(files: &[SourceFile<'_>], setup: &Setup<'_>) -> Findings<N> {
    let mut findings = Findings::new();
    audit::audit(files, setup, &mut |finding| findings.push(finding));
    findings
}
