//! `embedded-sec-sudoers-audit`: finds rules that give away more rights than they seem
//! to, in the text of sudoers files and of `doas.conf` that the owner of a device
//! supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the caller has to know
//!
//! The crate runs nothing, opens no file and does not decide whether a person may do
//! something. It cannot see who is in a group, who may write a file, or how sudo was
//! built. [`Policy`] says which program reads the text, who is meant to have full
//! rights, and in which groups everybody is. Texts that are included are not opened:
//! give them to [`audit_sudoers`] as well.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, names from tables of this crate, file indices, line numbers and
//! counts, never text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_sudoers_audit::{
//!     audit_sudoers, File, FindingKind, Policy, Program, Severity, Version,
//! };
//!
//! // NOPASSWD was meant for the first command only.
//! let text = b"
//! Defaults secure_path=/usr/sbin:/usr/bin:/sbin:/bin
//! operator ALL = NOPASSWD: /sbin/reboot, /usr/bin/vi /etc/motd
//! ";
//! let policy = Policy::new(Program::Sudo(Version::new(1, 9, 17, 2)));
//! let files = [File::new("/etc/sudoers", text)];
//! let findings = audit_sudoers::<32>(&files, &policy);
//!
//! assert_eq!(findings.contains(FindingKind::NoPasswordCarried), Some(true));
//! assert_eq!(findings.contains(FindingKind::CommandFullNoPassword), Some(true));
//! assert_eq!(findings.contains(FindingKind::PathMissing), Some(false));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod alias;
mod command;
mod defaults;
mod doas;
mod finding;
mod include;
mod judge;
mod path;
mod policy;
mod programs;
mod rules;
mod secret;
mod settings;
mod sudoers;
mod text;
mod variables;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use policy::{File, Policy, Program, Version};

/// Audits the texts of `/etc/sudoers` and of the files it includes.
///
/// The first text is the main one. The others are read where an include names them, in
/// any order. Those that no include names are judged after it.
///
/// At most `FINDINGS` findings are stored; see [`Findings::dropped`].
///
/// Without a finding, nothing that this crate looks for was found. That does not make
/// the rules safe; the README lists what is not checked.
#[must_use]
pub fn audit_sudoers<const FINDINGS: usize>(
    files: &[File<'_>],
    policy: &Policy<'_>,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    sudoers::audit(files, policy, &mut findings);
    findings
}

/// Audits the text of `/etc/doas.conf`.
///
/// The program in the policy does not matter here. Otherwise the same as
/// [`audit_sudoers`].
#[must_use]
pub fn audit_doas<const FINDINGS: usize>(
    text: &[u8],
    policy: &Policy<'_>,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    doas::audit(text, policy, &mut findings);
    findings
}
