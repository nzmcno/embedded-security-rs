//! Table entry types and the bounded slot-selection helper.

use core::net::Ipv6Addr;

use crate::addr::Ipv6Prefix;
use crate::finding::LearnSource;
use crate::mac::MacAddr;
use crate::message::RouterPreference;

/// RDNSS addresses stored per router for exact change comparison.
pub const MAX_RDNSS_PER_ROUTER: usize = 4;

/// An observed IPv6-to-MAC binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NeighborBinding {
    /// IPv6 address.
    pub ip: Ipv6Addr,
    /// MAC currently bound to `ip`.
    pub mac: MacAddr,
    /// When this IP-to-MAC pair was first seen.
    pub first_seen_ms: u64,
    /// When this IP-to-MAC pair was last seen.
    pub last_seen_ms: u64,
    /// Message type that last supplied the mapping.
    pub learned_from: LearnSource,
    /// MAC bound before the last applied change, if any.
    pub previous_mac: Option<MacAddr>,
    /// Time of the last applied change, if any.
    pub changed_at_ms: Option<u64>,
    /// Applied, non-stale MAC changes for this IP (saturating).
    pub changes: u16,
}

/// State kept per observed router (from its Router Advertisements).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouterState {
    /// Router link-local address.
    pub address: Ipv6Addr,
    /// Last observed MAC (link-layer source, else SLLA option).
    pub mac: Option<MacAddr>,
    /// Authorized by the policy at the last RA (or known, without allowlist).
    pub authorized: bool,
    /// First RA time.
    pub first_seen_ms: u64,
    /// Last RA time.
    pub last_seen_ms: u64,
    /// Last router lifetime.
    pub router_lifetime_s: u16,
    /// Last M flag.
    pub managed: bool,
    /// Last O flag.
    pub other: bool,
    /// Last effective default router preference.
    pub preference: RouterPreference,
    /// Last non-zero Cur Hop Limit (0 if never specified).
    pub cur_hop_limit: u8,
    /// Last advertised MTU.
    pub mtu: Option<u32>,
    pub(crate) rdnss: [Ipv6Addr; MAX_RDNSS_PER_ROUTER],
    pub(crate) rdnss_len: u8,
    pub(crate) rdnss_count: u8,
    pub(crate) rdnss_seen: bool,
    pub(crate) dnssl_fp: Option<u64>,
    pub(crate) captive_fp: Option<u64>,
    pub(crate) pref64: Option<Ipv6Prefix>,
}

impl RouterState {
    /// Stored RDNSS servers with non-zero lifetime from the last RA that
    /// carried RDNSS options (at most [`MAX_RDNSS_PER_ROUTER`]).
    #[must_use]
    pub fn rdnss(&self) -> &[Ipv6Addr] {
        self.rdnss.get(..usize::from(self.rdnss_len)).unwrap_or(&[])
    }

    /// Total distinct RDNSS servers in that RA (may exceed the stored ones;
    /// saturating).
    #[must_use]
    pub const fn rdnss_count(&self) -> u8 {
        self.rdnss_count
    }

    /// `true` once a DNSSL option with valid names has been seen.
    #[must_use]
    pub const fn has_dnssl(&self) -> bool {
        self.dnssl_fp.is_some()
    }

    /// `true` once a captive-portal option has been seen.
    #[must_use]
    pub const fn has_captive_portal(&self) -> bool {
        self.captive_fp.is_some()
    }

    /// Last advertised PREF64 prefix with non-zero lifetime.
    #[must_use]
    pub const fn pref64(&self) -> Option<Ipv6Prefix> {
        self.pref64
    }
}

/// A prefix advertised by a router (Prefix Information option).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrefixEntry {
    /// Advertising router.
    pub router: Ipv6Addr,
    /// Prefix.
    pub prefix: Ipv6Prefix,
    /// L flag of the last advertisement.
    pub on_link: bool,
    /// A flag of the last advertisement.
    pub autonomous: bool,
    /// Last valid lifetime.
    pub valid_lifetime_s: u32,
    /// Last preferred lifetime.
    pub preferred_lifetime_s: u32,
    /// First advertisement time.
    pub first_seen_ms: u64,
    /// Last advertisement time.
    pub last_seen_ms: u64,
    /// `last_seen_ms + valid lifetime`; `None` for an infinite lifetime.
    pub expires_at_ms: Option<u64>,
}

impl PrefixEntry {
    /// Expired at `now_ms` (inclusive).
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|t| now_ms >= t)
    }
}

/// A pending Duplicate Address Detection probe (NS from `::`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct DadProbe {
    pub(crate) target: Ipv6Addr,
    pub(crate) prober: Option<MacAddr>,
    pub(crate) at_ms: u64,
}

/// Outcome of [`choose_slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    /// Empty slot.
    Free(usize),
    /// Slot holding an expired / stale entry.
    Expired(usize),
    /// Slot holding the least recent live entry (eviction).
    Evicted(usize),
}

impl Slot {
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Free(i) | Self::Expired(i) | Self::Evicted(i) => i,
        }
    }
}

/// Picks the first free slot, else the first expired one, else the least
/// recent one (smallest `age`, lowest index on ties). `None` only when
/// `slots` is empty. One pass, O(len).
pub(crate) fn choose_slot<T>(
    slots: &[Option<T>],
    expired: impl Fn(&T) -> bool,
    age: impl Fn(&T) -> u64,
) -> Option<Slot> {
    let mut first_expired: Option<usize> = None;
    let mut oldest: Option<(usize, u64)> = None;
    for (index, slot) in slots.iter().enumerate() {
        match slot {
            None => return Some(Slot::Free(index)),
            Some(entry) => {
                if expired(entry) {
                    if first_expired.is_none() {
                        first_expired = Some(index);
                    }
                    continue;
                }
                let a = age(entry);
                match oldest {
                    Some((_, o)) if o <= a => {}
                    _ => oldest = Some((index, a)),
                }
            }
        }
    }
    if let Some(index) = first_expired {
        return Some(Slot::Expired(index));
    }
    oldest.map(|(index, _)| Slot::Evicted(index))
}

/// `ttl != 0` and at least `ttl` elapsed since `then` (inclusive). Time
/// going backwards never expires anything.
pub(crate) const fn elapsed_at_least(now_ms: u64, then_ms: u64, ttl_ms: u64) -> bool {
    ttl_ms != 0 && now_ms.saturating_sub(then_ms) >= ttl_ms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_choice_order() {
        let empty: [Option<u64>; 0] = [];
        assert_eq!(choose_slot(&empty, |_: &u64| false, |v: &u64| *v), None);
        let slots = [Some(5_u64), None, Some(1)];
        assert_eq!(choose_slot(&slots, |_: &u64| false, |v: &u64| *v), Some(Slot::Free(1)));
        let full = [Some(5_u64), Some(1), Some(1), Some(9)];
        assert_eq!(choose_slot(&full, |_: &u64| false, |v: &u64| *v), Some(Slot::Evicted(1)));
        assert_eq!(choose_slot(&full, |v: &u64| *v == 9, |v: &u64| *v), Some(Slot::Expired(3)));
        assert_eq!(Slot::Expired(3).index(), 3);
    }

    #[test]
    fn elapsed_boundaries() {
        assert!(!elapsed_at_least(100, 0, 0)); // ttl 0 = never
        assert!(!elapsed_at_least(99, 0, 100));
        assert!(elapsed_at_least(100, 0, 100));
        assert!(!elapsed_at_least(0, 100, 10)); // time went backwards
    }

    #[test]
    fn prefix_expiry_inclusive() {
        let e = PrefixEntry {
            router: Ipv6Addr::UNSPECIFIED,
            prefix: Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0).unwrap_or_else(|| unreachable!()),
            on_link: true,
            autonomous: true,
            valid_lifetime_s: 1,
            preferred_lifetime_s: 1,
            first_seen_ms: 0,
            last_seen_ms: 0,
            expires_at_ms: Some(1000),
        };
        assert!(!e.is_expired(999));
        assert!(e.is_expired(1000));
        let forever = PrefixEntry {
            expires_at_ms: None,
            ..e
        };
        assert!(!forever.is_expired(u64::MAX));
    }
}
