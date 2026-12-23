//! `embedded-sec-snmpd-config-audit`: judges the configuration of a net-snmp agent
//! that its owner supplies, the text of `snmpd.conf` or of the agent's persistent
//! file.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and no connections. Findings have a kind, a severity,
//! line numbers and counts. They never contain text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_snmpd_config_audit::{audit, FindingKind, Findings, Input, Severity};
//!
//! let text = b"agentaddress udp:192.0.2.10:161
//! rwcommunity example-name
//! ";
//! let findings: Findings<16> = audit(text, Input::Config);
//!
//! // Without a source, everybody may use the community, here also to write.
//! assert_eq!(findings.contains(FindingKind::SourceEveryone), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod finding;
mod keyword;
mod report;
mod server;
mod text;
mod users;
mod vacm;

pub use finding::{Finding, FindingKind, Findings, Severity};

/// Which file the text comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    /// `snmpd.conf`, written by the owner.
    Config,
    /// The persistent file that the agent writes, usually
    /// `/var/lib/net-snmp/snmpd.conf`. Keys are normal there, and that it opens no
    /// access or has no address is not reported.
    Persistent,
}

/// Audits a configuration as net-snmp 5.9.5.2 reads it.
///
/// Each file is judged alone. At most `N` findings are stored. See
/// [`Findings::dropped`].
#[must_use]
pub fn audit<const N: usize>(text: &[u8], input: Input) -> Findings<N> {
    let mut findings = Findings::new();
    report::run(text, input, &mut |finding| findings.push(finding));
    findings
}
