//! `embedded-sec-rauc-config-audit`: judges the configuration of the update tool
//! RAUC that its owner supplies, either the text of `system.conf` or that of a
//! bundle manifest.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and no connections. Findings name keys and lines.
//! They never contain text from the input. A good configuration does not show
//! that the signing keys are kept safely.
//!
//! # Example
//!
//! ```
//! use embedded_sec_rauc_config_audit::{audit_config, FindingKind, Findings, RaucVersion};
//!
//! let text = b"[system]
//! compatible=example-board
//! bootloader=uboot
//!
//! [keyring]
//! path=ca.cert.pem
//! ";
//! let version = Some(RaucVersion::new(1, 14, 0));
//! let findings: Findings<32> = audit_config(text, version);
//!
//! // Nothing in the text says so: both are defaults.
//! assert!(findings.contains(FindingKind::PlainAllowed));
//! assert!(findings.contains(FindingKind::RevocationNotChecked));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod config;
mod document;
mod finding;
mod key;
mod manifest;
mod path;
mod slots;
mod text;
mod version;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use key::Key;
pub use version::RaucVersion;

/// Audits the text of `system.conf`.
///
/// `version` is the version of RAUC on the device. Without it, each finding
/// assumes the worst version. Outside [`RaucVersion::OLDEST_COMPARED`] to
/// [`RaucVersion::NEWEST_COMPARED`] there is a finding that says so.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit_config<const N: usize>(text: &[u8], version: Option<RaucVersion>) -> Findings<N> {
    let mut findings = Findings::new();
    config::audit(text, version, &mut |finding| findings.push(finding));
    findings
}

/// Audits the text of a bundle manifest, `manifest.raucm`.
///
/// `version` is the oldest version of RAUC that is to install the bundle. The rest
/// is as for [`audit_config`].
#[must_use]
pub fn audit_manifest<const N: usize>(text: &[u8], version: Option<RaucVersion>) -> Findings<N> {
    let mut findings = Findings::new();
    manifest::audit(text, version, &mut |finding| findings.push(finding));
    findings
}
