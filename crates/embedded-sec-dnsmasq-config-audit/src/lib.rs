//! `embedded-sec-dnsmasq-config-audit`: finds open services, missing protection and
//! lines without effect in the configuration of dnsmasq, from the text of
//! `dnsmasq.conf` that its owner supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the caller has to know
//!
//! The text does not say which interface leads outside, so [`Policy`] does. An
//! interface that it does not name is reported as unknown. Files that the text
//! includes are not opened: give their texts to [`audit`] as well.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, option names from a table of this crate, file indices, line
//! numbers and counts, never text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_dnsmasq_config_audit::{audit, FindingKind, Policy, Severity, Version};
//!
//! let config: &[u8] = b"interface=br-lan
//! dhcp-range=192.168.1.100,192.168.1.200,12h
//! enable-tftp=wan0
//! tftp-root=/srv/tftp
//! ";
//! let policy = Policy::new(&["wan0"], &["br-lan"]).with_version(Version::new(2, 90));
//! let findings = audit::<48>(&[config], &policy);
//!
//! // DNS and DHCP stay inside, TFTP does not.
//! assert_eq!(findings.contains(FindingKind::DnsOutside), Some(false));
//! assert_eq!(findings.contains(FindingKind::DhcpOutside), Some(false));
//! assert_eq!(findings.contains(FindingKind::TftpOutside), Some(true));
//! // Off by default.
//! assert_eq!(findings.contains(FindingKind::RebindOff), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod dhcp;
mod dns;
mod exposure;
mod finding;
mod options;
mod policy;
mod reader;
mod system;
mod text;
mod tftp;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use policy::{Policy, Version};

use finding::Report;

/// Audits the texts of `dnsmasq.conf` and of the files it includes.
///
/// `files` holds the texts in the order in which dnsmasq reads them. Options from
/// the command line can be given as a text of their own, one per line and without
/// the leading dashes.
///
/// At most `FINDINGS` findings are stored; see [`Findings::dropped`].
///
/// Without a finding, nothing that this crate looks for was found. That does not
/// make the server safe; the README lists what is not checked.
#[must_use]
pub fn audit<const FINDINGS: usize>(files: &[&[u8]], policy: &Policy<'_>) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    if files.is_empty() {
        findings.add(Finding::new(Severity::High, FindingKind::NothingSupplied));
        return findings;
    }
    let seen = reader::check(files, policy, &mut findings);
    without_effect(&seen, &mut findings);

    // If the option is repeated, one other port is enough.
    let has_dns = !seen.has("port")
        || reader::named(files, "port").any(|setting| setting.value.number() != Some(0));
    exposure::audit(files, policy, &seen, has_dns, &mut findings);
    if has_dns {
        dns::audit(files, policy, &seen, &mut findings);
    } else {
        let kind = FindingKind::DnsOff;
        seen.report("port", Severity::Info, kind, &mut findings);
    }
    dhcp::audit(files, &mut findings);
    let as_root = system::runs_as_root(files, &seen);
    tftp::audit(files, &seen, as_root, &mut findings);
    system::audit(files, policy, &seen, &mut findings);
    findings
}

/// Reports options that need another one.
fn without_effect(seen: &reader::Seen, report: &mut dyn Report) {
    for (option, needed, severity) in options::NEEDS {
        if seen.any(needed).is_none() {
            seen.report(option, severity, FindingKind::WithoutEffect, report);
        }
    }
}
