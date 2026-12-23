//! `embedded-sec-sysctl-config-audit`: works out from the text of the `sysctl.conf` and
//! `sysctl.d` files of one's own Linux firmware image which lines count, and which of the values it
//! knows weaken the device.
//!
//! **Experimental source.** Code and tests authored but not compiled or executed. ESP32
//! compatibility is a design target, not a verified claim. Not ready for production use.
//!
//! The crate gets the content of the files as bytes. It opens no files, reads no running system and
//! changes nothing. You state which [`Tool`] applies the files, because the tools read different
//! files in different orders, and whether the device is a router.
//!
//! # No text in findings
//!
//! Findings carry a kind, a setting from the table of this crate, the index of the file and a line
//! number, but **no text from the files**.
//!
//! # What is not in the files is unknown
//!
//! Defaults differ between kernel versions, configurations and distributions. A setting that is not
//! in the files is therefore neither safe nor weak. [`Report::missing`] lists them.
//!
//! # Example
//!
//! ```
//! use embedded_sec_sysctl_config_audit::{
//!     audit_sysctl, ConfigFile, DeviceRole, FindingKind, Place, Setting, Severity, Tool,
//! };
//!
//! let files = [
//!     ConfigFile::new(Place::UsrLib, b"50-default.conf", b"fs.suid_dumpable = 0\n"),
//!     ConfigFile::new(Place::Etc, b"90-debug.conf", b"# for tests\nfs.suid_dumpable = 1\n"),
//! ];
//! let report = audit_sysctl::<16>(&files, Tool::SystemdSysctl, DeviceRole::Host);
//!
//! assert!(report.iter().any(|finding| {
//!     finding.severity == Severity::High
//!         && finding.kind == FindingKind::Weak(Setting::SuidDumpable)
//!         && finding.file == Some(1)
//!         && finding.line == Some(2)
//! }));
//! assert!(report.missing().contains(Setting::RandomizeVaSpace));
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
mod judge;
mod lines;
mod name;
mod setting;
mod value;

pub use audit::{audit_sysctl, visit_findings};
pub use finding::{Finding, FindingKind, Report, Severity, ValueProblem};
pub use input::{
    ConfigFile, DeviceRole, Place, Tool, MAX_ASSIGNMENTS, MAX_FILES, MAX_TOTAL_LEN,
};
pub use setting::{Setting, SettingSet};
