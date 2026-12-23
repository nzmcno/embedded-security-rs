//! Checks that compare peers and prefixes with each other.

use crate::finding::{Finding, FindingKind, Findings, Location, Severity};
use crate::model::{Endpoint, Entry, Peer, Routing};
use crate::prefix::{mask, Coverage, Family};
use crate::value::Host;

/// 2000::/3, the global unicast addresses of IPv6.
const GLOBAL_UNICAST: u128 = 0x2 << 124;
const GLOBAL_UNICAST_LEN: u8 = 3;

/// Orders entries by address, then length, then place. The prefixes inside a
/// prefix then follow it directly, and of identical ones the last is the one that
/// WireGuard keeps.
pub(crate) fn sort(entries: &mut [Entry]) {
    entries.sort_unstable_by_key(|entry| (entry.family, entry.bits, entry.len, entry.location));
}

fn is_identical(a: &Entry, b: &Entry) -> bool {
    a.family == b.family && a.bits == b.bits && a.len == b.len
}

/// `true` if `inner` is the same prefix or part of it.
fn contains(outer: &Entry, inner: &Entry) -> bool {
    outer.family == inner.family
        && outer.len <= inner.len
        && inner.bits & mask(outer.len) == outer.bits
}

/// The peer of an entry. Sections with the same public key are one peer.
fn identity(peers: &[Peer], entry: &Entry) -> u16 {
    peers
        .get(usize::from(entry.slot))
        .map_or(entry.slot, |peer| peer.identity)
}

/// Which peer gets the traffic for a prefix. `entries` must be sorted.
pub(crate) fn check_precedence<const F: usize>(
    peers: &[Peer],
    entries: &[Entry],
    findings: &mut Findings<F>,
) {
    let mut rest = entries;
    while let Some((entry, after)) = rest.split_first() {
        rest = after;
        let owner = identity(peers, entry);
        let is_last = |index: usize, other: &Entry| {
            !after
                .get(index + 1)
                .is_some_and(|next| is_identical(next, other))
        };

        // Of identical prefixes the last one counts.
        let last = after.iter().take_while(|other| is_identical(entry, other)).last();
        if let Some(last) = last {
            let (severity, kind) = if identity(peers, last) == owner {
                (Severity::Info, FindingKind::PrefixRepeated)
            } else if entry.len == 0 {
                (Severity::Medium, FindingKind::DefaultRouteTaken)
            } else {
                (Severity::Medium, FindingKind::PrefixTaken)
            };
            findings.push(Finding::new(severity, kind, entry.location).related_to(last.location));
            continue;
        }

        // Now all entries inside this one are more specific and win.
        let mut coverage = Coverage::new();
        let mut first: Option<Location> = None;
        let mut count = 0u32;
        let inside = after.iter().take_while(|other| contains(entry, other));
        for (index, other) in inside.enumerate() {
            if identity(peers, other) == owner || !is_last(index, other) {
                continue;
            }
            coverage.add(other.bits, other.len);
            first = first.or(Some(other.location));
            count = count.saturating_add(1);
        }
        if let Some(first) = first {
            let (severity, kind) = if coverage.fills(entry.len) {
                (Severity::Medium, FindingKind::PrefixShadowed)
            } else {
                (Severity::Info, FindingKind::PrefixSplit)
            };
            findings.push(
                Finding::new(severity, kind, entry.location)
                    .related_to(first)
                    .counted(count),
            );
        }
    }
}

/// `true` if the entries cover more than half of the addresses of a family, for
/// IPv6 of the global unicast addresses. The threshold is this crate's own. It
/// recognises `0.0.0.0/1` with `128.0.0.0/1` and lists that omit private networks.
fn covers_most<'a>(entries: impl Iterator<Item = &'a Entry>, family: Family) -> bool {
    let mut coverage = Coverage::new();
    let entries = entries.filter(|entry| entry.family == family);
    match family {
        Family::V4 => {
            for entry in entries {
                coverage.add(entry.bits, entry.len);
            }
            coverage.exceeds_half(0)
        }
        Family::V6 => {
            for entry in entries {
                if entry.len <= GLOBAL_UNICAST_LEN {
                    if GLOBAL_UNICAST & mask(entry.len) == entry.bits {
                        coverage.add(GLOBAL_UNICAST, GLOBAL_UNICAST_LEN);
                    }
                } else if entry.bits & mask(GLOBAL_UNICAST_LEN) == GLOBAL_UNICAST {
                    coverage.add(entry.bits, entry.len);
                }
            }
            coverage.exceeds_half(GLOBAL_UNICAST_LEN)
        }
    }
}

/// Default routes and endpoints. `entries` must be sorted.
pub(crate) fn check_routes<const F: usize>(
    peers: &[Peer],
    entries: &[Entry],
    routing: Routing,
    is_complete: bool,
    findings: &mut Findings<F>,
) {
    // Without automatic routes the effect is unknown.
    let severity = match routing {
        Routing::Automatic => Severity::Medium,
        Routing::Other => Severity::Info,
    };

    for (slot, peer) in peers.iter().enumerate() {
        match peer.endpoint {
            Endpoint::None => {
                let of_peer = || {
                    entries
                        .iter()
                        .filter(move |entry| usize::from(entry.slot) == slot)
                };
                if covers_most(of_peer(), Family::V4) || covers_most(of_peer(), Family::V6) {
                    let kind = FindingKind::DefaultRouteWithoutEndpoint;
                    findings.report(severity, kind, peer.location);
                }
            }
            Endpoint::Known(Host::Address(family, bits)) => {
                // wg-quick(8) promises special handling for /0 only.
                let around = entries.iter().find(|entry| {
                    entry.len > 0 && entry.family == family && bits & mask(entry.len) == entry.bits
                });
                if let Some(around) = around {
                    let kind = FindingKind::EndpointInTunnel;
                    let finding = Finding::new(severity, kind, peer.location);
                    findings.push(finding.related_to(around.location));
                }
            }
            Endpoint::Known(Host::Name) | Endpoint::Unreadable => {}
        }
    }

    // Says that something is absent, so every prefix must be known.
    if is_complete {
        let v4 = covers_most(entries.iter(), Family::V4);
        let v6 = covers_most(entries.iter(), Family::V6);
        let (present, absent) = match (v4, v6) {
            (true, false) => (Family::V4, Family::V6),
            (false, true) => (Family::V6, Family::V4),
            _ => return,
        };
        let widest = entries
            .iter()
            .filter(|entry| entry.family == present)
            .min_by_key(|entry| entry.len);
        if let Some(widest) = widest {
            findings.report(severity, FindingKind::Bypass(absent), widest.location);
        }
    }
}
