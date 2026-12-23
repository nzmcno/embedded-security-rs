//! `embedded-sec-sshd-config-audit`: judges the configuration of an OpenSSH server
//! that its owner supplies, either the text of `sshd_config` or the output of
//! `sshd -T`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and no connections. Findings name keywords and lines.
//! They never contain text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_sshd_config_audit::{audit, FindingKind, Findings, Input, OpenSshVersion};
//!
//! let text = b"PasswordAuthentication no
//! UsePAM yes
//! PermitRootLogin prohibit-password
//! ";
//! let version = Some(OpenSshVersion::new(9, 9));
//! let findings: Findings<16> = audit(text, Input::File, version);
//!
//! // Keyboard-interactive is on by default and asks PAM for the password.
//! assert!(findings.contains(FindingKind::KbdInteractivePassword));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod access;
mod algorithm;
mod finding;
mod keyword;
mod report;
mod settings;
mod text;
mod value;

pub use finding::{Finding, FindingKind, Findings, Scope, Severity};
pub use keyword::Keyword;

/// Where the text comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    /// The file `sshd_config`. A missing keyword means a default.
    File,
    /// The output of `sshd -T`. A missing keyword was not printed by this version,
    /// and its value is unknown.
    Effective,
}

/// A version of OpenSSH, such as 9.9. Patch levels (`p1`) do not matter here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpenSshVersion {
    // The order of the fields is the order of comparison.
    major: u8,
    minor: u8,
}

impl OpenSshVersion {
    /// The oldest version whose defaults this crate knows.
    pub const OLDEST_COMPARED: Self = Self::new(6, 0);
    /// The newest version whose defaults this crate knows.
    pub const NEWEST_COMPARED: Self = Self::new(10, 6);

    /// Creates a version. `ssh -V` prints it.
    #[must_use]
    pub const fn new(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }
}

/// Audits a configuration.
///
/// `version` is the version of the server that uses it. Without it, or with one
/// outside [`OLDEST_COMPARED`](OpenSshVersion::OLDEST_COMPARED) to
/// [`NEWEST_COMPARED`](OpenSshVersion::NEWEST_COMPARED), defaults that depend on
/// the version are reported as unknown.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit<const N: usize>(
    text: &[u8],
    input: Input,
    version: Option<OpenSshVersion>,
) -> Findings<N> {
    let mut findings = Findings::new();
    report::run(text, settings::Context { input, version }, &mut |finding| {
        findings.push(finding);
    });
    findings
}
