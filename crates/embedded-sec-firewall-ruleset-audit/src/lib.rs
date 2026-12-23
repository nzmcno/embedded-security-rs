//! `embedded-sec-firewall-ruleset-audit`: finds gaps in a packet filter whose owner
//! supplies the output of `iptables-save` and `ip6tables-save`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What the text does not show
//!
//! `iptables-save` shows only rules of iptables. Rules made with `nft`, for example
//! by firewalld, are not in it. **An empty output does not mean that there is no
//! firewall, and a good result does not mean that nothing else accepts or drops
//! packets.** Compare with `nft list ruleset`.
//!
//! # Unknown stays unknown
//!
//! A rule with a condition or target that this crate does not judge counts neither
//! as "matches everything" nor as "does not matter". If a result depends on such a
//! rule, a finding says so.
//!
//! # Example
//!
//! ```
//! use embedded_sec_firewall_ruleset_audit::{audit, Chain, FindingKind, ManagedPort, Settings};
//!
//! let ipv4 = b"*filter
//! :INPUT DROP [0:0]
//! :FORWARD DROP [0:0]
//! :OUTPUT ACCEPT [0:0]
//! -A INPUT -i lo -j ACCEPT
//! -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
//! -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
//! COMMIT
//! ";
//! // Up to 16 chains, 64 rules and 32 findings.
//! let findings = audit::<16, 64, 32>(ipv4, None, &Settings::new());
//!
//! let ssh = FindingKind::PortOpen(Chain::Input, ManagedPort::tcp(22));
//! assert_eq!(findings.contains(ssh), Some(true));
//! assert_eq!(findings.contains(FindingKind::Ipv6NotGiven), Some(true));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod condition;
mod finding;
mod forwarding;
mod model;
mod net;
mod packet;
mod ports;
mod rule;
mod settings;
mod structure;
mod survey;
mod text;
mod walk;

pub use finding::{Chain, Finding, FindingKind, Findings, Location, Severity, Table};
pub use net::Family;
pub use settings::{
    ManagedPort, Settings, Transport, DEFAULT_PORTS, DEFAULT_WORK_LIMIT, MAX_PORTS,
};

use model::{Model, Wanted};
use survey::{bit, Summary};
use walk::Work;

/// Audits the output of `iptables-save` and, if supplied, of `ip6tables-save`.
///
/// `CHAINS` and `RULES` limit the chains and rules of one table, `FINDINGS` the
/// stored findings. What does not fit is reported, not ignored.
///
/// Without `ipv6` the result contains [`FindingKind::Ipv6NotGiven`]. For a gateway
/// without IPv6 this is still worth checking, because the kernel may have it
/// enabled.
#[must_use]
pub fn audit<const CHAINS: usize, const RULES: usize, const FINDINGS: usize>(
    ipv4: &[u8],
    ipv6: Option<&[u8]>,
    settings: &Settings<'_>,
) -> Findings<FINDINGS> {
    let mut findings = Findings::new();
    if settings.ports.len() > MAX_PORTS {
        let kind = FindingKind::TooManyPorts;
        findings.report(Severity::High, kind, Location::NONE);
    }
    let summary =
        audit_text::<CHAINS, RULES, FINDINGS>(ipv4, Family::V4, settings, None, &mut findings);
    if let Some(ipv6) = ipv6 {
        let other = Some(&summary);
        audit_text::<CHAINS, RULES, FINDINGS>(ipv6, Family::V6, settings, other, &mut findings);
    } else {
        let kind = FindingKind::Ipv6NotGiven;
        findings.report(Severity::Medium, kind, Location::text(Family::V6));
    }
    findings
}

fn audit_text<const C: usize, const R: usize, const F: usize>(
    text: &[u8],
    family: Family,
    settings: &Settings<'_>,
    other: Option<&Summary>,
    findings: &mut Findings<F>,
) -> Summary {
    let summary = audit_filter::<C, R, F>(text, family, settings, other, findings);
    // One table after the other, so that only one is in memory.
    let nat: Option<Model<'_, C, R>> = model::read(text, family, Wanted::Nat, findings);
    if let Some(mut nat) = nat {
        forwarding::check(&mut nat, family, settings, findings);
    }
    summary
}

fn audit_filter<const C: usize, const R: usize, const F: usize>(
    text: &[u8],
    family: Family,
    settings: &Settings<'_>,
    other: Option<&Summary>,
    findings: &mut Findings<F>,
) -> Summary {
    let filter: Option<Model<'_, C, R>> = model::read(text, family, Wanted::Filter, findings);
    let Some(mut filter) = filter else {
        return Summary::UNKNOWN;
    };
    for chain in [Chain::Input, Chain::Forward, Chain::Output] {
        if let Some(start) = filter.built_in(chain) {
            filter.mark_reached(start, bit(chain));
        }
    }
    let mut work = Work::new(settings.work_limit);
    let summary = survey::survey(&filter, family, settings, other, &mut work, findings);
    let inbound = bit(Chain::Input) | bit(Chain::Forward);
    structure::check(&mut filter, family, inbound, settings, &mut work, findings);
    if work.exhausted {
        findings.report(
            Severity::High,
            FindingKind::WorkLimit,
            Location::text(family),
        );
    }
    if work.too_deep {
        findings.report(Severity::High, FindingKind::TooDeep, Location::text(family));
    }
    summary
}
