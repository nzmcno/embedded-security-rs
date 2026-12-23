//! `embedded-sec-pam-config-audit`: finds PAM stacks that let somebody in without a
//! check, limits of attempts that do not work, weak hash schemes and other risks, in
//! the text of `/etc/pam.d/*` or `/etc/pam.conf` that the owner of a device supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the caller has to know
//!
//! Give all texts of the directory, also `other` and those that are only included, with
//! their full paths on the device. The rules are those of Linux-PAM. Some changed
//! between releases, so state the [`Version`]. Without it, the worst case is assumed.
//!
//! The crate knows modules by their names, not what is in them. It does not read the
//! files that modules read.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, module names from a table of this crate, file indices, line
//! numbers and counts, never text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_pam_config_audit::{audit, File, FindingKind, Policy, Severity, Version};
//!
//! // `preauth` says yes to everybody who is not locked, and nothing refuses after it.
//! let login = b"auth required pam_faillock.so preauth deny=5
//! auth sufficient pam_unix.so
//! account required pam_unix.so
//! session required pam_unix.so
//! ";
//! let other = b"auth required pam_deny.so
//! account required pam_deny.so
//! ";
//! let files = [
//!     File::new("/etc/pam.d/login", login),
//!     File::new("/etc/pam.d/other", other),
//! ];
//! let policy = Policy::new().with_version(Version::new(1, 7, 4));
//! let findings = audit::<48>(&files, &policy);
//!
//! assert_eq!(findings.contains(FindingKind::StackOpen), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod control;
mod files;
mod finding;
mod judge;
mod lines;
mod modules;
mod options;
mod policy;
mod services;
mod stack;
mod text;

pub use finding::{Finding, FindingKind, Findings, Place, Severity, Stack};
pub use policy::{File, Policy, Version};

use files::{Files, MAX_FILES};
use finding::Report;

/// Audits the texts of PAM service files.
///
/// Each text of a directory `pam.d` is judged as a service. A text that others include
/// is judged as a part of them. `pam.conf` is judged if there is no such directory.
///
/// At most `FINDINGS` findings are stored; see [`Findings::dropped`].
///
/// Without a finding, nothing that this crate looks for was found. That does not make a
/// login safe; the README lists what is not checked.
#[must_use]
pub fn audit<const FINDINGS: usize>(files: &[File<'_>], policy: &Policy) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    if files.is_empty() {
        findings.add(Finding::new(Severity::High, FindingKind::NothingSupplied));
        return findings;
    }
    if files.len() > MAX_FILES {
        let place = Place {
            file: MAX_FILES,
            line: 1,
        };
        findings.add(Finding::new(Severity::High, FindingKind::LimitReached).at(place));
    }
    let mut files = Files::new(files);
    let included = lines::audit(&files, policy, &mut findings);
    services::audit(&mut files, &included, policy, &mut findings);
    findings
}
