//! `embedded-sec-swupdate-config-audit`: judges the texts of an SWUpdate setup that
//! its owner supplies, either `swupdate.cfg` or the `sw-description` of an image.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and no connections, and checks no signature. Findings
//! name settings and lines. They never contain text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_swupdate_config_audit::{
//!     audit_description, FindingKind, Findings, Setup, Signatures, SwupdateVersion,
//! };
//!
//! let text = br#"
//! software = {
//!     version = "2.1.0";
//!     hardware-compatibility: [ "1.0" ];
//!     images: ( {
//!         filename = "rootfs.ext4";
//!         type = "raw";
//!         device = "/dev/mmcblk0p2";
//!     } );
//! };
//! "#;
//! // The text does not show how the program was built.
//! let setup = Setup::new(Signatures::Cms).with_version(SwupdateVersion::new(2026, 12, 1));
//! let findings: Findings<32> = audit_description(text, setup);
//!
//! assert!(findings.contains(FindingKind::HashMissing));
//! assert!(findings.contains(FindingKind::OneCopy));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod config;
mod description;
mod finding;
mod lexer;
mod part;
mod path;
mod reader;
mod setting;
mod setup;
mod text;
mod values;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use setting::Setting;
pub use setup::{Setup, Signatures, SwupdateVersion, UpdateServer};

/// Audits the text of `swupdate.cfg`.
///
/// `setup` says what the text does not show. Whatever is left open there is judged
/// like the worst case.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit_config<const N: usize>(text: &[u8], setup: Setup) -> Findings<N> {
    let mut findings = Findings::new();
    config::audit(text, setup, &mut |finding| findings.push(finding));
    findings
}

/// Audits the text of a `sw-description`, in the syntax of libconfig or in JSON.
///
/// State the setup of the weakest device that is to install the image. All boards,
/// collections and modes in the text are judged. The rest is as for
/// [`audit_config`].
#[must_use]
pub fn audit_description<const N: usize>(text: &[u8], setup: Setup) -> Findings<N> {
    let mut findings = Findings::new();
    description::audit(text, setup, &mut |finding| findings.push(finding));
    findings
}
