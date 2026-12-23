//! `embedded-sec-bluez-config-audit`: judges `main.conf`, `input.conf` and
//! `network.conf` of BlueZ from the owner's embedded Linux device. It says where the
//! device is easier to pair with, to find or to control than its owner may think.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate uses no radio and no D-Bus and opens no files. Findings have a kind, a
//! severity and line numbers. They never contain text from the input. Programs can
//! change much of this while `bluetoothd` runs, which the files do not show.
//!
//! # Example
//!
//! ```
//! use embedded_sec_bluez_config_audit::{
//!     audit, BluezVersion, ConfigFile, FindingKind, Findings, Key,
//! };
//!
//! // The comment belongs to the value, so BlueZ refuses it and uses the default.
//! let text = b"[General]
//! ClassicBondedOnly=true # only bonded devices
//! ";
//! let version = Some(BluezVersion::new(5, 66));
//! let findings: Findings<16> = audit(ConfigFile::Input, text, version);
//!
//! let refused = FindingKind::ValueRefused(Key::ClassicBondedOnly);
//! assert_eq!(findings.contains(refused), Some(true));
//! assert_eq!(findings.contains(FindingKind::UnbondedInputByDefault), Some(true));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod finding;
mod judge;
mod key;
mod settings;
mod text;
mod value;
mod version;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use key::{ConfigFile, Key};
pub use version::BluezVersion;

/// Audits the text of one file.
///
/// Pass an empty text if the device does not have the file; BlueZ then uses its
/// defaults. `version` is the release of BlueZ on the device. Without it, defaults are
/// the worst of all compared releases. A release outside of
/// [`BluezVersion::OLDEST_COMPARED`] to [`BluezVersion::NEWEST_COMPARED`] is judged
/// like the nearest one, with a finding.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit<const N: usize>(
    file: ConfigFile,
    text: &[u8],
    version: Option<BluezVersion>,
) -> Findings<N> {
    let mut findings = Findings::new();
    let release = version.map(BluezVersion::release);
    let mut report = |finding| findings.push(finding);
    if version.is_some_and(|version| !version.is_compared()) {
        report(Finding::new(
            Severity::Low,
            FindingKind::VersionUnchecked,
            None,
        ));
    }
    let settings = settings::Settings::read(file, text, release, &mut report);
    judge::run(file, settings, release, &mut report);
    findings
}
