//! `embedded-sec-mosquitto-config-audit`: finds weaknesses and mistakes in the
//! configuration of an Eclipse Mosquitto MQTT broker, from the texts of
//! `mosquitto.conf` and of the ACL file that its owner supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # State the version
//!
//! Defaults differ between versions. Without `allow_anonymous`, 1.6 lets everybody
//! in and 2.0 nobody. With [`Version::Unknown`], such cases give findings of their
//! own instead of a guess.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, line numbers, counts and option names from a table of this
//! crate, never text from the input. The input itself still contains passwords and
//! names and remains the caller's to protect.
//!
//! # Example
//!
//! ```
//! use embedded_sec_mosquitto_config_audit::{audit, FindingKind, Version};
//!
//! let config = b"listener 1883
//! allow_anonymous true
//! ";
//! // Up to 4 listeners and 32 findings.
//! let findings = audit::<4, 32>(config, None, Version::V2_1);
//!
//! assert!(findings.contains(FindingKind::AnonymousAllowed));
//! assert!(findings.contains(FindingKind::ListenerWithoutTls));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod acl;
mod bridge;
mod config;
mod finding;
mod listener;
mod options;
mod text;

pub use finding::{Finding, FindingKind, Findings, Location, Severity, Source};

/// The version of the broker, as `mosquitto -h` prints it.
///
/// The rules come from 1.6.15, 2.0.23 and 2.1.4. Other releases of the same series
/// can differ in details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Version {
    /// Not known. What depends on the version gives a finding.
    Unknown,
    /// 1.6. Earlier versions were not studied.
    V1_6,
    /// 2.0.
    V2_0,
    /// 2.1. Later versions were not studied.
    V2_1,
}

/// Audits the text of `mosquitto.conf` and, if it is given, the text of the ACL
/// file that `acl_file` names.
///
/// At most `LISTENERS` listeners are evaluated. More of them give
/// [`FindingKind::TooManyListeners`].
///
/// Without a finding, nothing that this crate looks for was found. That does not
/// make the broker safe; the README lists what is not checked.
#[must_use]
pub fn audit<const LISTENERS: usize, const FINDINGS: usize>(
    config: &[u8],
    acl: Option<&[u8]>,
    version: Version,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    let clients =
        config::audit::<LISTENERS, FINDINGS>(config, acl.is_some(), version, &mut findings);
    if let Some(text) = acl {
        acl::audit(text, version, clients, &mut findings);
    }
    findings
}
