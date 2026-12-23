//! `embedded-sec-openvpn-config-audit`: judges the configuration of an OpenVPN server or
//! client that its owner supplies as text.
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
//! use embedded_sec_openvpn_config_audit::{audit, FindingKind, Findings, Severity, Version};
//!
//! let text = b"client
//! dev tun
//! remote vpn.example.net 1194
//! ca ca.crt
//! cert client.crt
//! key client.key
//! ";
//! let findings: Findings<16> = audit(text, Some(Version::V2_6));
//!
//! // Without remote-cert-tls, another client of the same CA can pose as the server.
//! assert_eq!(findings.contains(FindingKind::ServerNotVerified), Some(true));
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
mod option;
mod report;
mod seen;
mod text;
mod value;

pub use finding::{Finding, FindingKind, Findings, Severity};

/// The release series of OpenVPN that reads the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Version {
    /// 2.4, checked against 2.4.12.
    V2_4,
    /// 2.5, checked against 2.5.11.
    V2_5,
    /// 2.6, checked against 2.6.24.
    V2_6,
    /// 2.7, checked against 2.7.10.
    V2_7,
}

/// Audits a configuration as OpenVPN reads it.
///
/// Defaults and accepted options depend on the version. With `None`, the audit takes the
/// worst of all versions from 2.4 to 2.7 that accept every option of the text.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit<const N: usize>(text: &[u8], version: Option<Version>) -> Findings<N> {
    let mut findings = Findings::new();
    report::run(text, version, &mut |finding| findings.push(finding));
    findings
}
