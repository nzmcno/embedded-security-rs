//! Finds weak and unclear settings in the configuration files of hostapd and
//! wpa_supplicant.
//!
//! The owner of an access point or gateway supplies the text of `hostapd.conf` or
//! `wpa_supplicant.conf`. The crate opens no file and uses no radio. Each
//! [`Finding`] has a stable code, a severity and a [`Location`], and never a part
//! of the text.
//!
//! No finding does not mean that the network is secure. The README lists what is
//! not judged and where the crate reads a text differently from the programs.
//!
//! ```
//! use embedded_sec_hostapd_config_audit::{audit_hostapd, FindingKind, Severity};
//!
//! let text = b"interface=wlan0\nssid=example\nwpa_passphrase=correct horse battery staple\n";
//! let findings = audit_hostapd::<16>(text);
//!
//! // A passphrase alone has no effect: `wpa=2` is missing.
//! assert_eq!(findings.contains(FindingKind::OpenDespiteSettings), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod eap;
mod field;
mod finding;
mod hostapd;
mod names;
mod secret;
mod supplicant;
mod text;
mod value;

pub use field::Field;
pub use finding::{Finding, FindingKind, Findings, Location, Severity};

/// Judges the text of a `hostapd.conf`.
///
/// `N` is the largest number of findings that are stored. Every network is judged
/// by itself: the one at the beginning, and one for each `bss=`.
#[must_use]
pub fn audit_hostapd<const N: usize>(text: &[u8]) -> Findings<N> {
    let mut findings = Findings::new();
    hostapd::audit(text, &mut |finding| findings.push(finding));
    findings
}

/// Judges the text of a `wpa_supplicant.conf`.
///
/// `N` is the largest number of findings that are stored. Every `network` block is
/// judged by itself, also a disabled one. Only its `priority` is compared with that of
/// the other blocks, among those that are not disabled.
#[must_use]
pub fn audit_wpa_supplicant<const N: usize>(text: &[u8]) -> Findings<N> {
    let mut findings = Findings::new();
    supplicant::audit(text, &mut |finding| findings.push(finding));
    findings
}
