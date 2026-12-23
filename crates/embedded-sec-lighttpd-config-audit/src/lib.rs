//! `embedded-sec-lighttpd-config-audit`: finds open sockets, missing TLS, logins that
//! protect nothing and exposed services in the configuration of lighttpd, from the
//! text of `lighttpd.conf` that its owner supplies.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the caller has to know
//!
//! The text does not say which address leads outside, so [`Policy`] does. An address
//! that it does not name is reported as unknown. Files that the text includes are not
//! opened: give their texts to [`audit`] as well. Defaults differ between releases, so
//! state the [`Version`]. Without it, the oldest one is assumed.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, option names from a table of this crate, file indices, line
//! numbers and counts, never text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_lighttpd_config_audit::{
//!     audit, File, FindingKind, Policy, Severity, Version,
//! };
//!
//! // `mod_auth` is missing in the list, so nobody is asked for a password.
//! let text = br#"
//! server.modules = ("mod_access", "mod_status")
//! server.username = "www"
//! auth.backend = "htdigest"
//! auth.require = ("/status" => (
//!     "method" => "digest", "realm" => "device", "require" => "valid-user"))
//! status.status-url = "/status"
//! "#;
//! let policy = Policy::new(&[], &[]).with_version(Version::new(1, 4, 85));
//! let files = [File::new("/etc/lighttpd/lighttpd.conf", text)];
//! let findings = audit::<48>(&files, &policy);
//!
//! assert_eq!(findings.contains(FindingKind::ModuleMissing), Some(true));
//! assert_eq!(findings.contains(FindingKind::StatusOpen), Some(true));
//! assert_eq!(findings.contains(FindingKind::RunsAsRoot), Some(false));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod access;
mod condition;
mod config;
mod finding;
mod handlers;
mod include;
mod listen;
mod modules;
mod options;
mod policy;
mod reader;
mod server;
mod text;
mod tls;
mod value;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use policy::{File, Policy, Version};

use access::Guard;
use config::Config;
use finding::Report;
use listen::Sockets;

/// Audits the texts of `lighttpd.conf` and of the files it includes.
///
/// The first text is the main one. The others are read where an `include` names them,
/// in any order. Those that no `include` names are judged after it.
///
/// At most `FINDINGS` findings are stored; see [`Findings::dropped`].
///
/// Without a finding, nothing that this crate looks for was found. That does not
/// make the server safe; the README lists what is not checked.
#[must_use]
pub fn audit<const FINDINGS: usize>(
    files: &[File<'_>],
    policy: &Policy<'_>,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    if files.is_empty() {
        findings.add(Finding::new(Severity::High, FindingKind::NothingSupplied));
        return findings;
    }
    let mut config = Config::new();
    reader::read(files, policy, &mut config, &mut findings);
    modules::read(&mut config, policy, &mut findings);
    modules::audit(&config, &mut findings);

    let sockets = Sockets::read(&config, policy);
    listen::audit(&config, &sockets, &mut findings);
    tls::audit(&config, policy, &sockets, &mut findings);
    access::audit(&config, &sockets, &mut findings);
    let guard = Guard::new(&config, &sockets);
    handlers::audit(&config, policy, &guard, &mut findings);
    server::audit(&config, policy, &mut findings);
    findings
}
