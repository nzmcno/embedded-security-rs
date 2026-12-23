//! Judges the text of `miniupnpd.conf`, the settings of the service that opens ports
//! of a router for programs in the home network (UPnP, NAT-PMP, PCP).
//!
//! > **Experimental source.** Code and tests authored but not compiled or executed.
//! > ESP32 compatibility is a design target, not a verified claim. Not ready for
//! > production use.
//!
//! [`audit`] takes the text, which the owner of the router supplies, and a [`Setup`]
//! with facts that the text does not have: the version, the firewall, the networks
//! at home. It returns [`Findings`].
//!
//! The crate opens no file and sends nothing. Findings have codes, names of settings
//! from the table of this crate, line numbers and counts. They never have text from
//! the input.
//!
//! ```rust
//! use embedded_sec_miniupnpd_config_audit::{audit, FindingKind, Setup, Severity, Version};
//!
//! // The last rule has no mask, so it denies one address and not all of them.
//! let text = b"\
//! ext_ifname=wan0
//! listening_ip=br-lan
//! allow 1024-65535 192.168.1.0/24 1024-65535
//! deny 0-65535 0.0.0.0 0-65535
//! ";
//! let setup = Setup::unknown().with_version(Version::new(2, 3, 14));
//! let findings = audit::<32>(text, &setup);
//! assert_eq!(findings.contains(FindingKind::RuleMaskMissing), Some(true));
//! assert_eq!(findings.contains(FindingKind::RulesOpenEnd), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::Medium));
//! ```
//!
//! No findings does not mean that a router is safe. The README lists what is not
//! checked.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(any(test, feature = "std"))]
extern crate std;

mod access;
mod compare;
mod finding;
mod lines;
mod names;
mod net;
mod rules;
mod service;
mod setup;
mod text;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use setup::{Firewall, Network, Setup, Version};

use finding::Report;
use rules::RuleSet;

/// Judges one text and keeps up to `FINDINGS` findings.
///
/// The text is the whole file. What is not stated in `setup` is judged like the worst
/// case.
///
/// The work is limited: a fixed number of walks over the text, 64 rules and 1 000 000
/// comparisons with a rule. Reaching a limit gives a finding.
#[must_use]
pub fn audit<const FINDINGS: usize>(text: &[u8], setup: &Setup<'_>) -> Findings<FINDINGS> {
    let mut findings = Findings::<FINDINGS>::new();
    if text::is_utf16(text) {
        findings.add(Finding::new(Severity::High, FindingKind::Utf16));
        return findings;
    }
    let mut rules = RuleSet::new();
    lines::check(text, setup, &mut rules, &mut findings);
    let is_own_only = service::check(text, setup, &mut findings);
    access::check(&rules, setup, is_own_only, &mut findings);
    findings
}
