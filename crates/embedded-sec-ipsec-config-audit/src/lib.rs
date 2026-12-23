//! `embedded-sec-ipsec-config-audit`: finds weak algorithms, peers that are not really
//! checked, traffic that leaves without protection, short secrets and open control
//! sockets in the settings of strongSwan, from the texts that the owner of the device
//! supplies: `swanctl.conf`, `strongswan.conf`, `ipsec.conf` and `ipsec.secrets`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the caller has to know
//!
//! Each [`Source`] names the file that its text comes from, since the formats differ.
//! [`Policy`] can hold the version of strongSwan: some defaults changed, and without a
//! version the worst one counts. Files that a text includes are not opened: give their
//! texts to [`audit`] as well, with [`Source::within`] if the `include` stands inside a
//! section. For `ipsec.conf`, [`Policy::with_own_side`] states which side is this device.
//!
//! # Nothing from the input comes out
//!
//! Findings carry codes, names of settings from the tables of this crate, file indices,
//! line numbers and counts, never text from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_ipsec_config_audit::{audit, FindingKind, Format, Policy, Severity, Source};
//!
//! let config = b"connections {
//!   gateway {
//!     version = 2
//!     remote_addrs = gw.example
//!     proposals = aes256-sha256-ecp384, 3des-sha1-modp1024
//!     remote {
//!       auth = pubkey
//!     }
//!     children {
//!       net {
//!         esp_proposals = aes256gcm16-ecp384
//!         start_action = trap
//!       }
//!     }
//!   }
//! }
//! ";
//! let sources = [Source::new(Format::Swanctl, config)];
//! let findings = audit::<48>(&sources, &Policy::new());
//!
//! // The second proposal counts, too: the peer may choose it.
//! assert_eq!(findings.contains(FindingKind::CipherSmallBlock), Some(true));
//! assert_eq!(findings.contains(FindingKind::GroupWeak), Some(true));
//! // Without `id`, every certificate of a trusted authority is this gateway.
//! assert_eq!(findings.contains(FindingKind::PeerAnyName), Some(true));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod auth;
mod finding;
mod ipsec_conf;
mod policy;
mod proposal;
mod reader;
mod secret;
mod secrets_file;
mod strongswan;
mod swanctl;
mod syntax;
mod table;
mod text;
mod totals;
mod traffic;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use policy::{Format, Policy, Side, Source, Version};

use finding::Report;
use totals::Totals;

/// Audits the texts of the settings.
///
/// `sources` holds the texts in the order in which strongSwan reads them, since a later
/// setting replaces an earlier one. The order between different formats does not
/// matter.
///
/// At most `FINDINGS` findings are stored; see [`Findings::dropped`].
///
/// Without a finding, nothing that this crate looks for was found. That does not
/// make the tunnel safe; the README lists what is not checked.
///
/// The caller should erase texts with secrets from memory afterwards.
#[must_use]
pub fn audit<const FINDINGS: usize>(
    sources: &[Source<'_>],
    policy: &Policy,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    audit_into(sources, policy, &mut findings);
    findings
}

/// The part that does not depend on the capacity, so that it is compiled once.
fn audit_into(sources: &[Source<'_>], policy: &Policy, report: &mut dyn Report) {
    if sources.is_empty() {
        report.add(Finding::new(Severity::High, FindingKind::NothingSupplied));
        return;
    }
    reader::check(sources, report);
    if policy.is_older_than_known() {
        report.add(Finding::new(Severity::Medium, FindingKind::VersionOld));
    } else if policy.is_newer_than_known() {
        report.add(Finding::new(Severity::Info, FindingKind::VersionNew));
    }
    let mut totals = Totals::new();
    // Each of these has a large table of its own, one after the other.
    strongswan::audit(sources, policy, &mut totals, report);
    swanctl::audit(sources, policy, &mut totals, report);
    ipsec_conf::audit(sources, policy, &mut totals, report);
    secrets_file::audit(sources, policy, &mut totals, report);
    totals.report(report);
}
