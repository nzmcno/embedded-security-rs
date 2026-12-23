//! Judges the text of `smb.conf` (Samba) or `ksmbd.conf` (ksmbd, the file server in
//! the Linux kernel).
//!
//! > **Experimental source.** Code and tests authored but not compiled or executed.
//! > ESP32 compatibility is a design target, not a verified claim. Not ready for
//! > production use.
//!
//! [`audit`] takes one text that the owner of a device supplies, and a [`Policy`] with
//! facts that the text does not have: the program and its version, the interfaces
//! outside and inside, a firewall. It returns [`Findings`].
//!
//! The crate opens no file and sends nothing. Findings have codes, names of settings
//! from the table of this crate, line numbers and counts. They never have text from
//! the input.
//!
//! ```rust,ignore
//! use embedded_sec_smb_config_audit::{audit, Policy, Program, Version};
//!
//! let program = Program::Samba(Some(Version::new(4, 20, 1)));
//! let policy = Policy::new(program, &["wan0"], &["br-lan"]);
//! let findings = audit::<32>(b"[usb]\npath = /mnt/usb\nguest ok = yes\n", &policy);
//! for finding in findings.iter() {
//!     println!("{finding}");
//! }
//! ```
//!
//! No findings does not mean that a server is safe. The README lists what is not
//! checked.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(any(test, feature = "std"))]
extern crate std;

mod commands;
mod exposure;
mod finding;
mod hosts;
mod policy;
mod reader;
mod server;
mod settings;
mod shares;
mod syntax;
mod text;
mod values;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use policy::{Policy, Program, Version};

use finding::Report;
use reader::Section;

/// Judges one text and keeps up to `FINDINGS` findings.
///
/// The text is the whole file. Put included files in the place of the line that
/// includes them; the line itself still gives a finding if it stays.
///
/// The work is limited: two walks over the text and one for each of at most 64
/// shares, or two for a share of Samba that begins before a default in `[global]`.
/// More shares give a finding.
#[must_use]
pub fn audit<const FINDINGS: usize>(text: &[u8], policy: &Policy<'_>) -> Findings<FINDINGS> {
    let mut findings = Findings::<FINDINGS>::new();
    if text::is_utf16(text) {
        findings.add(Finding::new(Severity::High, FindingKind::Utf16));
        return findings;
    }
    let text = match text.strip_prefix(b"\xEF\xBB\xBF") {
        Some(rest) => {
            let finding = Finding::new(Severity::Medium, FindingKind::ByteOrderMark);
            findings.add(finding.at(Some(1)));
            rest
        }
        None => text,
    };
    let global = reader::collect(text, policy, Section::Global, None, None, &mut findings);
    let shares = syntax::check(text, policy, &global, &mut findings);
    server::check(policy, &global, &mut findings);
    let has_host_limit = hosts::check_global(&global, &mut findings);
    exposure::check(policy, &global, has_host_limit, &mut findings);
    shares::check(text, policy, &global, &shares, has_host_limit, &mut findings);
    findings
}
