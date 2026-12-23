//! `embedded-sec-mender-config-audit`: judges the configuration of the Mender
//! update client that the owner of a device supplies: `mender.conf`,
//! `mender-connect.conf` and the fallback file of each.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and no connections. Findings name settings, files
//! and lines. They never contain text from the input. A good configuration does
//! not show that the server and the signing keys are kept safely.
//!
//! # Example
//!
//! ```
//! use embedded_sec_mender_config_audit::{audit_client, FindingKind, Findings, Source, Version};
//!
//! let main = br#"{
//!     "ServerURL": "https://updates.fleet.internal",
//!     "HttpsClient": { "SkipVerify": false }
//! }"#;
//! let fallback = br#"{ "skipverify": true }"#;
//! let version = Some(Version::new(5, 2, 1));
//! let findings: Findings<32> =
//!     audit_client(Source::Text(main), Source::Text(fallback), version);
//!
//! // `SkipVerify` stands in the wrong place, so the fallback file decides.
//! assert!(findings.contains(FindingKind::KeyMisplaced));
//! assert!(findings.contains(FindingKind::CertNotChecked));
//! // Nothing in the text says so: without a key, no signature is needed.
//! assert!(findings.contains(FindingKind::Unsigned));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod client;
mod connect;
mod context;
mod document;
mod finding;
mod json;
mod key;
mod path;
mod servers;
mod settings;
mod text;

use core::fmt;

pub use context::Version;
pub use finding::{File, Finding, FindingKind, Findings, Severity};
pub use key::Key;

/// What the caller knows about one of the two files.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source<'a> {
    /// The content of the file.
    Text(&'a [u8]),
    /// The device does not have this file.
    Absent,
    /// It is not known whether the file exists or what it contains. Settings
    /// that are missing in the other file are then not judged, and a finding says
    /// so.
    NotSupplied,
}

/// Shows the length of a text, not the text.
impl fmt::Debug for Source<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(f, "Text({} bytes)", text.len()),
            Self::Absent => f.write_str("Absent"),
            Self::NotSupplied => f.write_str("NotSupplied"),
        }
    }
}

/// Audits the configuration of the update client.
///
/// `main` is `/etc/mender/mender.conf`, `fallback` is
/// `/var/lib/mender/mender.conf`. `version` is what `mender-update --version` or,
/// before 4.0, `mender --version` prints. It is not the version of the package,
/// which has other numbers. Without it, each finding assumes the worst version.
/// Outside [`Version::OLDEST_CLIENT`] to [`Version::NEWEST_CLIENT`] there is a
/// finding that says so.
///
/// `N` is the number of findings to store; 32 is enough for most texts. Check
/// [`Findings::dropped`].
#[must_use]
pub fn audit_client<const N: usize>(
    main: Source<'_>,
    fallback: Source<'_>,
    version: Option<Version>,
) -> Findings<N> {
    let mut findings = Findings::new();
    client::audit(main, fallback, version, &mut |finding| {
        findings.push(finding);
    });
    findings
}

/// Audits the configuration of `mender-connect`, the program for the remote
/// terminal, file transfer and port forwarding.
///
/// `main` is `/etc/mender/mender-connect.conf`, `fallback` is
/// `/var/lib/mender/mender-connect.conf`. `version` is what
/// `mender-connect version` prints. The rest is as for [`audit_client`], with
/// [`Version::OLDEST_CONNECT`] to [`Version::NEWEST_CONNECT`].
#[must_use]
pub fn audit_connect<const N: usize>(
    main: Source<'_>,
    fallback: Source<'_>,
    version: Option<Version>,
) -> Findings<N> {
    let mut findings = Findings::new();
    connect::audit(main, fallback, version, &mut |finding| {
        findings.push(finding);
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_shows_no_text() {
        assert_eq!(format!("{:?}", Source::Text(b"hidden")), "Text(6 bytes)");
        assert_eq!(format!("{:?}", Source::Absent), "Absent");
        assert_eq!(format!("{:?}", Source::NotSupplied), "NotSupplied");
    }
}
