//! `embedded-sec-time-sync-config-audit`: finds time sources without authentication,
//! clocks that others can set, open time servers and weak keys in the settings of
//! chrony, ntpd, NTPsec, `systemd-timesyncd` and the ntpd of BusyBox, from the text
//! that the owner of the device supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the caller has to know
//!
//! [`Policy`] names the program that reads the text, since the same line means
//! different things to different programs. It can also hold the version, whether the
//! device has a clock with a battery, and whether a firewall protects it. What is left
//! out is judged like the worse case. Files that the text includes are not opened:
//! give their texts to [`audit`] as well.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, names of settings from the tables of this crate, file indices,
//! line numbers and counts, never text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_time_sync_config_audit::{audit, FindingKind, Policy, Program, Severity};
//!
//! let config: &[u8] = b"server a.example iburst nts
//! server b.example iburst
//! makestep 1 -1
//! allow
//! ";
//! let findings = audit::<48>(&[config], &Policy::new(Program::Chrony));
//!
//! // One of the two has no authentication, and the clock may jump at any time.
//! assert_eq!(findings.contains(FindingKind::NoAuthentication), Some(false));
//! assert_eq!(findings.contains(FindingKind::PartlyAuthenticated), Some(true));
//! assert_eq!(findings.contains(FindingKind::StepAnytime), Some(true));
//! // `allow` without a network lets everybody in.
//! assert_eq!(findings.contains(FindingKind::ServerOpen), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::Medium));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod busybox;
mod chrony;
mod finding;
mod keys;
mod ntp;
mod policy;
mod reader;
mod sources;
mod tables;
mod text;
mod timesyncd;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use policy::{Clock, Policy, Program, Version};

use finding::Report;

/// Audits the texts of the settings.
///
/// `files` holds the texts in the order in which the program reads them. See
/// [`Program::BusyboxNtpd`] for arguments instead of a file.
///
/// At most `FINDINGS` findings are stored; see [`Findings::dropped`].
///
/// Without a finding, nothing that this crate looks for was found. That does not
/// make the time trustworthy; the README lists what is not checked.
#[must_use]
pub fn audit<const FINDINGS: usize>(files: &[&[u8]], policy: &Policy) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    if files.is_empty() {
        findings.add(Finding::new(Severity::High, FindingKind::NothingSupplied));
        return findings;
    }
    reader::check(files, policy.program(), &mut findings);
    check_version(policy, &mut findings);
    match policy.program() {
        Program::Chrony => chrony::audit(files, policy, &mut findings),
        Program::Ntpd | Program::Ntpsec => ntp::audit(files, policy, &mut findings),
        Program::Timesyncd => timesyncd::audit(files, policy, &mut findings),
        Program::BusyboxNtpd => busybox::audit(files, policy, &mut findings),
    }
    findings
}

/// Audits the text of a key file: `keyfile` of chrony, `keys` of ntpd and NTPsec, `-k`
/// of BusyBox.
///
/// It reports weak types and short keys by line. No key, key number or type comes out.
/// The caller should erase the text from memory afterwards.
#[must_use]
pub fn audit_keys<const FINDINGS: usize>(text: &[u8], policy: &Policy) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    keys::audit(text, policy, &mut findings);
    findings
}

/// Reports a version whose defaults this crate does not know.
fn check_version(policy: &Policy, report: &mut dyn Report) {
    let (Some(version), Some((oldest, newest))) = (policy.version(), policy.known_versions())
    else {
        return;
    };
    if version < oldest {
        report.add(Finding::new(Severity::Medium, FindingKind::VersionOld));
    } else if version > newest {
        report.add(Finding::new(Severity::Info, FindingKind::VersionNew));
    }
}
