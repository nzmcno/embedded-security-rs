//! `embedded-sec-dbus-policy-audit`: judges the configuration files of a D-Bus
//! message bus that its owner supplies: `system.conf`, `session.conf` and the files
//! in `system.d`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files, connects to no bus and sends no messages. Findings name
//! elements, attributes, limits, files by their index, and lines. They never contain
//! text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_dbus_policy_audit::{audit_text, Bus, FindingKind, Findings};
//!
//! let text = br#"<busconfig>
//!   <policy user="updater">
//!     <allow own="com.example.Updater"/>
//!   </policy>
//!   <policy context="default">
//!     <allow send_interface="com.example.Updater"/>
//!   </policy>
//! </busconfig>
//! "#;
//! let findings: Findings<32> = audit_text(text, Bus::System);
//!
//! // Holds for every service with this interface, not only for the updater.
//! assert!(findings.contains(FindingKind::SendWithoutDestination));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod audit;
mod finding;
mod input;
mod item;
mod rule;
mod text;
mod value;
mod walk;
mod xml;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use input::{Bus, ConfigFile};
pub use item::Item;

/// Audits a single file, for example one from `system.d`.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit_text<const N: usize>(text: &[u8], bus: Bus) -> Findings<N> {
    audit_files(&[ConfigFile::new("", text)], bus)
}

/// Audits the files of one bus together, the main file first and the others in the
/// order in which the bus reads them.
///
/// Rules of one file can lift those of another, so supply all of them. At most 128
/// files are read.
#[must_use]
pub fn audit_files<const N: usize>(files: &[ConfigFile<'_>], bus: Bus) -> Findings<N> {
    let mut findings = Findings::new();
    audit::audit(files, bus, &mut |finding| findings.push(finding));
    findings
}
