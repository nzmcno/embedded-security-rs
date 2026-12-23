//! `embedded-sec-wireguard-config-audit`: finds mistakes in a WireGuard
//! configuration that its owner supplies, either as the text that `wg setconf` or
//! `wg-quick` reads or as typed records.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # The secrets stay out
//!
//! `PrivateKey` and `PresharedKey` are reduced to a [`KeyStatus`] while they are
//! read. No type of this crate holds one, and no function returns, prints, hashes
//! or compares one. Findings never contain text from the input. The input itself
//! still contains the keys and remains the caller's to protect.
//!
//! # Example
//!
//! ```
//! use embedded_sec_wireguard_config_audit::{audit_text, Consumer, FindingKind};
//!
//! let text = b"[Interface]
//! Address = 10.0.0.1/24
//! ListenPort = 51820
//! PrivateKey = PRIVATE+PRIVATE+PRIVATE+PRIVATE+PRIVATE+KEY=
//! [Peer]
//! PublicKey = PEER0001PEER0001PEER0001PEER0001PEER0001KEY=
//! AllowedIPs = 10.0.0.2/24
//! [Peer]
//! PublicKey = PEER0002PEER0002PEER0002PEER0002PEER0002KEY=
//! AllowedIPs = 10.0.0.3/24
//! ";
//! // Up to 8 peers, 32 prefixes and 32 findings.
//! let findings = audit_text::<8, 32, 32>(text, Consumer::WgQuick);
//!
//! // Both peers claim 10.0.0.0/24, so the second one gets all of it.
//! assert!(findings.contains(FindingKind::PrefixTaken));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod checks;
mod field;
mod finding;
mod key;
mod model;
mod prefix;
mod settings;
mod text;
mod value;

pub use field::Field;
pub use finding::{Finding, FindingKind, Findings, Location, Severity};
pub use key::{KeyStatus, PublicKey};
pub use prefix::{Family, Prefix, PrefixError};
pub use settings::{InterfaceSettings, PeerSettings};

use model::Model;

/// The program that reads the text. The two accept different keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Consumer {
    /// `wg-quick`, which also handles addresses, routes, DNS and hooks.
    WgQuick,
    /// `wg setconf`, `wg syncconf` or `wg addconf`.
    Wg,
}

/// Audits the text of a configuration.
///
/// At most `PEERS` peers and `PREFIXES` entries of `AllowedIPs` are compared with
/// each other. More of them give [`FindingKind::TooManyPeers`] or
/// [`FindingKind::TooManyPrefixes`]; each line is still checked on its own.
#[must_use]
pub fn audit_text<const PEERS: usize, const PREFIXES: usize, const FINDINGS: usize>(
    text: &[u8],
    consumer: Consumer,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    let mut model = Model::<PEERS, PREFIXES>::new();
    if text::read(text, consumer, &mut model, &mut findings) {
        model.finish(&mut findings);
    }
    findings
}

/// Audits settings that firmware keeps in code. See [`audit_text`] for the
/// capacities.
///
/// The crate cannot know which routes the firmware sets. Findings about routing
/// are therefore only [`Severity::Info`].
#[must_use]
pub fn audit_settings<const PEERS: usize, const PREFIXES: usize, const FINDINGS: usize>(
    interface: &InterfaceSettings,
    peers: &[PeerSettings<'_>],
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    let mut model = Model::<PEERS, PREFIXES>::new();
    settings::load(interface, peers, &mut model, &mut findings);
    model.finish(&mut findings);
    findings
}
