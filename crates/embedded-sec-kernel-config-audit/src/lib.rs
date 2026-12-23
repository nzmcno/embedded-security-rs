//! `embedded-sec-kernel-config-audit`: finds settings that weaken a device in the
//! `.config` of a Linux kernel that the developer of the image supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate gets the text of the file, or the unpacked content of
//! `/proc/config.gz`, as bytes. It opens no files and looks at no running kernel.
//!
//! # Missing is not the same as off
//!
//! `# CONFIG_X is not set`, `CONFIG_X=n` and a missing line are three different
//! [states](OptionState). For a missing option, [`MissingReason`] says why it is
//! missing, as far as the text shows it. What could not be judged is a finding for
//! which [`FindingKind::is_unknown`] is true.
//!
//! # No text in findings
//!
//! The built-in command line can contain passwords. Findings carry names from this
//! crate's own tables and line numbers, but **no text from the file**.
//!
//! # What an empty report means
//!
//! It means that none of these checks found anything, not that the kernel is safe. Only the
//! options that [`visit_options`] lists are read. Not seen are, for example, signatures that
//! `module.sig_enforce=1` or an IMA policy requires, lockdown that `CONFIG_LSM` or `lsm=` starts,
//! settings at run time, and whether the file belongs to the kernel on the device.
//!
//! # Example
//!
//! ```
//! use embedded_sec_kernel_config_audit::{
//!     audit_config, Context, FindingKind, MemoryAccess, Severity,
//! };
//!
//! let text = b"CONFIG_DEVMEM=y\n# CONFIG_STRICT_DEVMEM is not set\n";
//! let report = audit_config::<64>(text, &Context::new());
//!
//! assert_eq!(report.highest_severity(), Some(Severity::High));
//! assert!(report
//!     .iter()
//!     .any(|finding| finding.kind == FindingKind::MemoryDevice(MemoryAccess::Unrestricted)));
//! // Two lines are not a complete configuration, so most options were not judged.
//! assert!(report.is_incomplete());
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod arguments;
mod audit;
mod context;
mod finding;
mod scan;
mod symbol;

pub use arguments::MAX_ARGUMENTS;
pub use audit::{audit_config, visit_findings, visit_options};
pub use context::{Architecture, Context, DeviceStage, Facts, FileKind, KernelVersion};
pub use finding::{
    ArgumentEffect, CommandLineUse, Finding, FindingKind, IncompleteReason, MemoryAccess,
    MissingReason, OptionReport, OptionState, Report, Severity,
};
pub use scan::MAX_FILE_LEN;
