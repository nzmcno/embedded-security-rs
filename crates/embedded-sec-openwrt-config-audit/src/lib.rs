//! Audit of configuration files of an OpenWrt router.
//!
//! You supply the text of one file from `/etc/config/` and say which file it is.
//! You get findings with a stable code, a severity and a line number. Nothing is
//! read from a device, nothing is changed.
//!
//! No text of the file is returned: not in a finding, not in `Debug` or `Display`
//! output. Findings still say where a router is weak, so treat them like the file.
//!
//! ```
//! use embedded_sec_openwrt_config_audit::{audit, ConfigFile, FindingKind, Policy, Severity};
//!
//! let text = b"
//! config defaults
//!         option input 'REJECT'
//!         option forward 'REJECT'
//!
//! config zone
//!         option name 'wan'
//!         list network 'wan'
//!         list network 'wan6'
//!         option input 'REJECT'
//!
//! config rule
//!         option src 'wan'
//!         option proto 'all'
//!         option dest_port '51820'
//!         option target 'ACCEPT'
//! ";
//! // Room for 32 sections and 32 findings.
//! let findings = audit::<32, 32>(ConfigFile::Firewall, Some(text), &Policy::new());
//!
//! // With all protocols, firewall4 ignores the port.
//! assert_eq!(findings.contains(FindingKind::RuleOpensAll), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
//!
//! No finding does not mean that a router is secure. The README lists what is not
//! checked and where this crate may read a file differently from the router.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod dhcp;
mod document;
mod dropbear;
mod file;
mod finding;
mod firewall;
mod policy;
mod ports;
mod reader;
mod rpcd;
mod text;
mod uhttpd;
mod wireless;

pub use file::ConfigFile;
pub use finding::{Finding, FindingKind, Findings, Severity};
pub use policy::Policy;

use document::Document;
use finding::Report;

/// Judges the text of one file.
///
/// Pass `None` for `text` if the file does not exist: that is a finding, not a
/// clean result.
///
/// `SECTIONS` is the number of sections that are kept, for example 64; a firewall
/// file as shipped has 13. `FINDINGS` is the number of findings that are kept.
/// Both arrays are on the stack. Whatever does not fit is reported or counted.
#[must_use]
pub fn audit<const SECTIONS: usize, const FINDINGS: usize>(
    file: ConfigFile,
    text: Option<&[u8]>,
    policy: &Policy<'_>,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    judge::<SECTIONS>(file, text, policy, &mut findings);
    findings
}

fn judge<const SECTIONS: usize>(
    file: ConfigFile,
    text: Option<&[u8]>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    let Some(text) = text else {
        report.add(Finding::new(Severity::High, FindingKind::FileMissing));
        return;
    };
    let Some(text) = reader::check_characters(text, report) else {
        return;
    };
    let spec = file.spec();
    let document = Document::<SECTIONS>::read(text, spec, report);
    if document.is_empty() {
        report.add(Finding::new(Severity::High, FindingKind::FileEmpty));
        return;
    }
    // A section that did not fit may be the one.
    if !document.incomplete && document.entries(spec.main).next().is_none() {
        report.add(Finding::new(Severity::Medium, FindingKind::SectionMissing));
    }
    document.check_options(report);
    match file {
        ConfigFile::Wireless => wireless::audit(&document, report),
        ConfigFile::Firewall => firewall::audit(&document, policy, report),
        ConfigFile::Dropbear => dropbear::audit(&document, policy, report),
        ConfigFile::Uhttpd => uhttpd::audit(&document, policy, report),
        ConfigFile::Dhcp => dhcp::audit(&document, policy, report),
        ConfigFile::Rpcd => rpcd::audit(&document, report),
    }
}
