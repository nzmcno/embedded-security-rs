//! Observation tests: every finding on and off, table eviction and expiry
//! boundaries (public API only).

mod common;

use core::net::Ipv6Addr;

use common::*;
use embedded_sec_ndp_observation::{
    AuthorizedRouter, ConfigChange, DadConflictKind, Error, Finding, FindingKind, Findings,
    Ipv6Meta, Ipv6Prefix, LearnSource, MacAddr, MessageType, NdpMonitor, NdpMonitorConfig,
    NdpPolicy, Outcome, PrefixIssue, RogueReason, RouterPreference, Severity, Violation,
};

type Mon = NdpMonitor<8, 4, 8, 4>;

const POLICY: NdpPolicy<'static> = NdpPolicy::DEFAULT;
const PREFIX1: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0);
const PREFIX2: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0);
const DNS2: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x54);

fn mon() -> Mon {
    NdpMonitor::new(NdpMonitorConfig::DEFAULT)
}

fn mon_with(config: NdpMonitorConfig) -> Mon {
    NdpMonitor::new(config)
}

fn p64(addr: Ipv6Addr) -> Ipv6Prefix {
    Ipv6Prefix::new(addr, 64).expect("valid prefix")
}

/// Seals the checksum for `meta` and observes the message.
fn feed<const N: usize, const R: usize, const P: usize, const D: usize, const M: usize>(
    m: &mut NdpMonitor<N, R, P, D>,
    policy: &NdpPolicy<'_>,
    msg: &[u8],
    meta: &Ipv6Meta,
    now_ms: u64,
    out: &mut Findings<M>,
) -> Outcome {
    let sealed = seal(meta.source, meta.destination, msg);
    m.observe(policy, &sealed, meta, now_ms, out)
}

fn ra_meta() -> Ipv6Meta {
    meta(ROUTER, ALL_NODES, ROUTER_MAC)
}

/// Minimal RA from ROUTER: hop limit 64, lifetime 1800, SLLA ROUTER_MAC.
fn basic_ra(flags: u8, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut options = vec![slla(ROUTER_MAC)];
    options.extend_from_slice(extra);
    ra(64, flags, 1800, &options)
}

fn kinds<const M: usize>(out: &Findings<M>) -> Vec<FindingKind> {
    out.iter().map(Finding::kind).collect()
}

// ----- routers ----------------------------------------------------------------

#[test]
fn first_full_ra_learns_state_and_reports_new_router_only() {
    let mut m = mon();
    let mut out: Findings<16> = Findings::new();
    let outcome = feed(&mut m, &POLICY, &RA_FULL, &ra_meta(), 1_000, &mut out);
    assert_eq!(outcome, Outcome::Accepted(MessageType::RouterAdvertisement));
    assert_eq!(kinds(&out), vec![FindingKind::NewRouter]);
    assert_eq!(out.max_severity(), Some(Severity::Info));
    let Some(Finding::NewRouter {
        router,
        mac,
        router_lifetime_s,
        at_ms,
    }) = out.get(0).copied()
    else {
        panic!("expected NewRouter");
    };
    assert_eq!((router, mac, router_lifetime_s, at_ms), (ROUTER, Some(ROUTER_MAC), 1800, 1_000));

    let r = m.router(&ROUTER).expect("router tracked");
    assert_eq!(r.mtu, Some(1500));
    assert_eq!(r.rdnss(), &[DNS]);
    assert_eq!(r.rdnss_count(), 1);
    assert!(r.has_dnssl() && r.has_captive_portal());
    assert_eq!(
        r.pref64(),
        Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xDB8, 0x64, 0, 0, 0, 0, 0), 96)
    );
    assert_eq!(r.preference, RouterPreference::High);
    assert_eq!(r.cur_hop_limit, 64);
    assert!(!r.authorized); // no allowlist, first sight
    assert_eq!(m.prefixes().count(), 1);
    let binding = m.neighbor(&ROUTER).expect("router MAC learned from SLLA");
    assert_eq!(binding.mac, ROUTER_MAC);
    assert_eq!(binding.learned_from, LearnSource::RouterAdvertisement);
    assert_eq!(m.stats().unknown_options, 1);
    assert_eq!(m.stats().messages, 1);

    // Identical RA later: nothing new.
    out.clear();
    feed(&mut m, &POLICY, &RA_FULL, &ra_meta(), 2_000, &mut out);
    assert!(out.is_empty(), "{:?}", kinds(&out));
    assert!(m.router(&ROUTER).expect("tracked").authorized);
}

#[test]
fn rogue_router_not_allowlisted() {
    let routers = [AuthorizedRouter::new(ROUTER2)];
    let policy = NdpPolicy {
        authorized_routers: Some(&routers),
        ..NdpPolicy::DEFAULT
    };
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &policy, &basic_ra(0, &[]), &ra_meta(), 0, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::RogueRouter {
            router: ROUTER,
            reason: RogueReason::NotAllowlisted,
            ..
        }
    )));
    assert_eq!(out.max_severity(), Some(Severity::High));
    // Empty allowlist: every router is rogue.
    let none: [AuthorizedRouter; 0] = [];
    let strict = NdpPolicy {
        authorized_routers: Some(&none),
        ..NdpPolicy::DEFAULT
    };
    out.clear();
    feed(&mut mon(), &strict, &basic_ra(0, &[]), &ra_meta(), 0, &mut out);
    assert!(out.contains_kind(FindingKind::RogueRouter));
}

#[test]
fn authorized_router_is_not_rogue() {
    let routers = [AuthorizedRouter::with_mac(ROUTER, ROUTER_MAC)];
    let policy = NdpPolicy {
        authorized_routers: Some(&routers),
        ..NdpPolicy::DEFAULT
    };
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &policy, &basic_ra(0, &[]), &ra_meta(), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::RogueRouter));
    assert!(m.router(&ROUTER).expect("tracked").authorized);
    // MAC cannot be checked when neither link source nor SLLA is present.
    out.clear();
    let no_mac = ra(64, 0, 1800, &[]);
    feed(&mut mon(), &policy, &no_mac, &Ipv6Meta::new(ROUTER, ALL_NODES, 255), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::RogueRouter));
}

#[test]
fn rogue_router_mac_mismatch() {
    let routers = [AuthorizedRouter::with_mac(ROUTER, ROUTER_MAC)];
    let policy = NdpPolicy {
        authorized_routers: Some(&routers),
        ..NdpPolicy::DEFAULT
    };
    let mut out: Findings<8> = Findings::new();
    // Link-layer source MAC_B, SLLA ROUTER_MAC: spoofed source address.
    feed(&mut mon(), &policy, &basic_ra(0, &[]), &meta(ROUTER, ALL_NODES, MAC_B), 0, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::RogueRouter {
            reason: RogueReason::MacMismatch {
                expected: ROUTER_MAC,
                observed: MAC_B
            },
            ..
        }
    )));
    assert!(out.contains_kind(FindingKind::LinkLayerMismatch));
}

#[test]
fn router_deprecation_and_unauthorized_zero_lifetime() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &basic_ra(0, &[]), &ra_meta(), 0, &mut out);
    out.clear();
    let zero = ra(64, 0, 0, &[slla(ROUTER_MAC)]);
    feed(&mut m, &POLICY, &zero, &ra_meta(), 100, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::RouterDeprecated]);
    assert_eq!(out.max_severity(), Some(Severity::Low));
    // Still lifetime 0: no new deprecation.
    out.clear();
    feed(&mut m, &POLICY, &zero, &ra_meta(), 200, &mut out);
    assert!(out.is_empty(), "{:?}", kinds(&out));

    // Unknown router (no allowlist, never seen) with lifetime 0.
    out.clear();
    let other = ra(64, 0, 0, &[slla(ROUTER2_MAC)]);
    feed(&mut m, &POLICY, &other, &meta(ROUTER2, ALL_NODES, ROUTER2_MAC), 300, &mut out);
    assert!(out.contains_kind(FindingKind::ZeroLifetimeFromUnauthorizedRouter));
    assert!(out.contains_kind(FindingKind::NewRouter));

    // Allowlisted router whose first RA has lifetime 0: nothing about lifetime.
    let routers = [AuthorizedRouter::new(ROUTER)];
    let policy = NdpPolicy {
        authorized_routers: Some(&routers),
        ..NdpPolicy::DEFAULT
    };
    out.clear();
    feed(&mut mon(), &policy, &zero, &ra_meta(), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::ZeroLifetimeFromUnauthorizedRouter));
    assert!(!out.contains_kind(FindingKind::RouterDeprecated));
}

fn config_change_after(first: &[u8], second: &[u8]) -> Vec<ConfigChange> {
    let mut m = mon();
    let mut out: Findings<16> = Findings::new();
    feed(&mut m, &POLICY, first, &ra_meta(), 0, &mut out);
    out.clear();
    feed(&mut m, &POLICY, second, &ra_meta(), 1_000, &mut out);
    out.iter()
        .filter_map(|f| match f {
            Finding::RouterConfigChanged { router, change, .. } => {
                assert_eq!(*router, ROUTER);
                Some(*change)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn flag_and_preference_changes() {
    // M flag on
    assert_eq!(
        config_change_after(&basic_ra(0x00, &[]), &basic_ra(0x80, &[])),
        vec![ConfigChange::ManagedFlag { old: false, new: true }]
    );
    // O flag off
    assert_eq!(
        config_change_after(&basic_ra(0x40, &[]), &basic_ra(0x00, &[])),
        vec![ConfigChange::OtherFlag { old: true, new: false }]
    );
    // preference medium -> high (Prf 01 = 0x08)
    assert_eq!(
        config_change_after(&basic_ra(0x00, &[]), &basic_ra(0x08, &[])),
        vec![ConfigChange::Preference {
            old: RouterPreference::Medium,
            new: RouterPreference::High
        }]
    );
    // reserved preference (0x10) is treated as medium: no change from medium
    assert!(config_change_after(&basic_ra(0x00, &[]), &basic_ra(0x10, &[])).is_empty());
    // preference ignored when the new lifetime is 0
    let zero_high = ra(64, 0x08, 0, &[slla(ROUTER_MAC)]);
    assert!(config_change_after(&basic_ra(0x00, &[]), &zero_high).is_empty());
}

#[test]
fn hop_limit_and_mtu_changes() {
    let a = ra(64, 0, 1800, &[slla(ROUTER_MAC), mtu(1500)]);
    let b = ra(32, 0, 1800, &[slla(ROUTER_MAC), mtu(1400)]);
    assert_eq!(
        config_change_after(&a, &b),
        vec![
            ConfigChange::CurHopLimit { old: 64, new: 32 },
            ConfigChange::Mtu { old: 1500, new: 1400 }
        ]
    );
    // unspecified hop limit (0) and an absent MTU option are not changes
    let c = ra(0, 0, 1800, &[slla(ROUTER_MAC)]);
    assert!(config_change_after(&a, &c).is_empty());
}

#[test]
fn rdnss_changes() {
    let a = basic_ra(0, &[rdnss(600, &[DNS])]);
    let b = basic_ra(0, &[rdnss(600, &[DNS2])]);
    assert_eq!(
        config_change_after(&a, &b),
        vec![ConfigChange::Rdnss {
            old_count: 1,
            new_count: 1,
            first_new: Some(DNS2)
        }]
    );
    // reordering is not a change
    let ab = basic_ra(0, &[rdnss(600, &[DNS, DNS2])]);
    let ba = basic_ra(0, &[rdnss(600, &[DNS2, DNS])]);
    assert!(config_change_after(&ab, &ba).is_empty());
    // removal via lifetime 0 is a change to an empty set
    let gone = basic_ra(0, &[rdnss(0, &[DNS])]);
    assert_eq!(
        config_change_after(&a, &gone),
        vec![ConfigChange::Rdnss {
            old_count: 1,
            new_count: 0,
            first_new: None
        }]
    );
    // absent RDNSS option is not a change
    assert!(config_change_after(&a, &basic_ra(0, &[])).is_empty());
}

#[test]
fn dnssl_captive_and_pref64_changes() {
    let d1 = basic_ra(0, &[dnssl(600, b"\x07example\x03org\x00")]);
    let d2 = basic_ra(0, &[dnssl(600, b"\x07example\x03net\x00")]);
    let d1_upper = basic_ra(0, &[dnssl(600, b"\x07EXAMPLE\x03ORG\x00")]);
    assert_eq!(config_change_after(&d1, &d2), vec![ConfigChange::Dnssl]);
    assert!(config_change_after(&d1, &d1_upper).is_empty()); // case-insensitive

    let c1 = basic_ra(0, &[captive(b"https://example.org/a")]);
    let c2 = basic_ra(0, &[captive(b"https://example.org/b")]);
    assert_eq!(config_change_after(&c1, &c2), vec![ConfigChange::CaptivePortal]);
    assert!(config_change_after(&c1, &c1).is_empty());

    let top1 = [0x20, 0x01, 0x0D, 0xB8, 0, 0x64, 0, 0, 0, 0, 0, 0];
    let top2 = [0x20, 0x01, 0x0D, 0xB8, 0, 0x65, 0, 0, 0, 0, 0, 0];
    let p1 = basic_ra(0, &[pref64(top1, 1800)]);
    let p2 = basic_ra(0, &[pref64(top2, 1800)]);
    let changes = config_change_after(&p1, &p2);
    assert_eq!(changes.len(), 1);
    assert!(matches!(changes[0], ConfigChange::Pref64 { .. }));
    assert_eq!(changes[0].severity(), Severity::Medium);
    // PREF64 with lifetime 0 is not compared
    let p0 = basic_ra(0, &[pref64(top2, 0)]);
    assert!(config_change_after(&p1, &p0).is_empty());
}

#[test]
fn mtu_below_minimum_boundary() {
    let mut out: Findings<8> = Findings::new();
    feed(&mut mon(), &POLICY, &basic_ra(0, &[mtu(1279)]), &ra_meta(), 0, &mut out);
    assert!(out.iter().any(|f| matches!(f, Finding::MtuBelowMinimum { mtu: 1279, .. })));
    out.clear();
    feed(&mut mon(), &POLICY, &basic_ra(0, &[mtu(1280)]), &ra_meta(), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::MtuBelowMinimum));
}

#[test]
fn unexpected_rdnss_checks_every_address() {
    let expected = [DNS];
    let policy = NdpPolicy {
        expected_rdnss: Some(&expected),
        ..NdpPolicy::DEFAULT
    };
    // 5 servers (more than stored per router), only the last is unexpected.
    let servers = [DNS, DNS, DNS, DNS, DNS2];
    let mut out: Findings<8> = Findings::new();
    feed(&mut mon(), &policy, &basic_ra(0, &[rdnss(600, &servers)]), &ra_meta(), 0, &mut out);
    assert_eq!(out.count_kind(FindingKind::UnexpectedRdnss), 1);
    assert!(out.iter().any(|f| matches!(f, Finding::UnexpectedRdnss { server: DNS2, .. })));
    // Off without allowlist; lifetime-0 servers are not checked.
    out.clear();
    feed(&mut mon(), &POLICY, &basic_ra(0, &[rdnss(600, &[DNS2])]), &ra_meta(), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::UnexpectedRdnss));
    out.clear();
    feed(&mut mon(), &policy, &basic_ra(0, &[rdnss(0, &[DNS2])]), &ra_meta(), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::UnexpectedRdnss));
}

// ----- prefixes -------------------------------------------------------------------

#[test]
fn unexpected_prefix_on_and_off() {
    let expected = [p64(PREFIX1)];
    let policy = NdpPolicy {
        expected_prefixes: Some(&expected),
        ..NdpPolicy::DEFAULT
    };
    let mut out: Findings<8> = Findings::new();
    let good = basic_ra(0, &[pio(PREFIX1, 64, 0xC0, 3600, 1800)]);
    feed(&mut mon(), &policy, &good, &ra_meta(), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::UnexpectedPrefix));
    out.clear();
    let bad = basic_ra(0, &[pio(PREFIX2, 64, 0xC0, 3600, 1800)]);
    feed(&mut mon(), &policy, &bad, &ra_meta(), 0, &mut out);
    assert!(out.iter().any(|f| matches!(f, Finding::UnexpectedPrefix { prefix, .. } if *prefix == p64(PREFIX2))));
    // Same prefix with a different length is unexpected too.
    out.clear();
    let other_len = basic_ra(0, &[pio(PREFIX1, 48, 0xC0, 3600, 1800)]);
    feed(&mut mon(), &policy, &other_len, &ra_meta(), 0, &mut out);
    assert!(out.contains_kind(FindingKind::UnexpectedPrefix));
}

#[test]
fn prefix_lifecycle() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let one = basic_ra(0, &[pio(PREFIX1, 64, 0xC0, 3600, 1800)]);
    feed(&mut m, &POLICY, &one, &ra_meta(), 0, &mut out);
    // First RA from a new router: prefixes learned silently.
    assert!(!out.contains_kind(FindingKind::PrefixAdded));
    out.clear();
    let two = basic_ra(0, &[pio(PREFIX1, 64, 0xC0, 3600, 1800), pio(PREFIX2, 64, 0xC0, 3600, 1800)]);
    feed(&mut m, &POLICY, &two, &ra_meta(), 1_000, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::PrefixAdded]);
    assert_eq!(m.prefixes().count(), 2);
    // preferred -> 0: deprecated (once)
    out.clear();
    let dep = basic_ra(0, &[pio(PREFIX2, 64, 0xC0, 3600, 0)]);
    feed(&mut m, &POLICY, &dep, &ra_meta(), 2_000, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::PrefixDeprecated]);
    out.clear();
    feed(&mut m, &POLICY, &dep, &ra_meta(), 3_000, &mut out);
    assert!(out.is_empty());
    // valid -> 0: withdrawn and removed
    let gone = basic_ra(0, &[pio(PREFIX2, 64, 0xC0, 0, 0)]);
    feed(&mut m, &POLICY, &gone, &ra_meta(), 4_000, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::PrefixWithdrawn]);
    assert_eq!(m.prefixes().count(), 1);
    // withdrawing an untracked prefix reports nothing
    out.clear();
    feed(&mut m, &POLICY, &gone, &ra_meta(), 5_000, &mut out);
    assert!(out.is_empty());
}

#[test]
fn invalid_prefixes_are_reported_not_stored() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let bad = basic_ra(
        0,
        &[
            pio(PREFIX1, 64, 0xC0, 100, 200), // preferred > valid
            pio(Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0), 64, 0xC0, 100, 50), // link-local
        ],
    );
    feed(&mut m, &POLICY, &bad, &ra_meta(), 0, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::InvalidPrefix {
            issue: PrefixIssue::PreferredExceedsValid,
            ..
        }
    )));
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::InvalidPrefix {
            issue: PrefixIssue::LinkLocal,
            ..
        }
    )));
    assert_eq!(m.prefixes().count(), 0);
}

#[test]
fn prefix_expiry_boundary() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let short = basic_ra(0, &[pio(PREFIX1, 64, 0xC0, 10, 10)]); // valid 10 s
    let empty = basic_ra(0, &[]);
    feed(&mut m, &POLICY, &short, &ra_meta(), 0, &mut out);
    let entry = *m.prefixes().next().expect("stored");
    assert_eq!(entry.expires_at_ms, Some(10_000));
    feed(&mut m, &POLICY, &empty, &ra_meta(), 1, &mut out); // router now known
    out.clear();
    // 1 ms before expiry: still tracked, re-advertisement is not "added".
    feed(&mut m, &POLICY, &short, &ra_meta(), 9_999, &mut out);
    assert!(!out.contains_kind(FindingKind::PrefixAdded));
    // Expiry is inclusive: at last_seen + valid it is gone.
    assert_eq!(m.expire(9_999 + 9_999), 0);
    assert_eq!(m.expire(9_999 + 10_000), 1);
    assert_eq!(m.prefixes().count(), 0);
    out.clear();
    feed(&mut m, &POLICY, &short, &ra_meta(), 30_000, &mut out);
    assert!(out.contains_kind(FindingKind::PrefixAdded));
    // Infinite valid lifetime never expires.
    let forever = basic_ra(0, &[pio(PREFIX2, 64, 0xC0, u32::MAX, u32::MAX)]);
    feed(&mut m, &POLICY, &forever, &ra_meta(), 40_000, &mut out);
    assert!(m.prefixes().any(|p| p.prefix == p64(PREFIX2) && p.expires_at_ms.is_none()));
    assert_eq!(m.stats().prefix_expirations, 1);
}

#[test]
fn prefix_expired_in_place_counts_and_readds() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let short = basic_ra(0, &[pio(PREFIX1, 64, 0xC0, 1, 1)]);
    feed(&mut m, &POLICY, &short, &ra_meta(), 0, &mut out);
    out.clear();
    feed(&mut m, &POLICY, &short, &ra_meta(), 1_000, &mut out); // exactly expired
    assert!(out.contains_kind(FindingKind::PrefixAdded));
    assert_eq!(m.stats().prefix_expirations, 1);
    assert_eq!(m.prefixes().count(), 1);
}

#[test]
fn prefix_table_eviction() {
    let mut m: NdpMonitor<4, 2, 2, 2> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
    let mut out: Findings<16> = Findings::new();
    let prefixes = [PREFIX1, PREFIX2, Ipv6Addr::new(0x2001, 0xDB8, 3, 0, 0, 0, 0, 0)];
    for (i, p) in prefixes.iter().enumerate() {
        let t = u64::try_from(i).expect("small") * 1_000;
        feed(&mut m, &POLICY, &basic_ra(0, &[pio(*p, 64, 0xC0, 3600, 1800)]), &ra_meta(), t, &mut out);
    }
    assert_eq!(m.prefixes().count(), 2);
    assert_eq!(m.stats().prefix_evictions, 1);
    // least recently seen (PREFIX1) was evicted
    assert!(!m.prefixes().any(|p| p.prefix == p64(PREFIX1)));
}

// ----- neighbours ----------------------------------------------------------------

fn na_meta() -> Ipv6Meta {
    meta(HOST, ALL_NODES, MAC_A)
}

#[test]
fn mapping_change_and_flip_flop() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    assert!(out.is_empty());
    assert_eq!(m.neighbor(&HOST).expect("bound").mac, MAC_A);

    // B claims HOST with O=1: change applied.
    let claim_b = na(0x20, HOST, Some(MAC_B));
    feed(&mut m, &POLICY, &claim_b, &meta(HOST, ALL_NODES, MAC_B), 1_000, &mut out);
    assert_eq!(out.len(), 1);
    let Some(Finding::NeighborMappingChanged {
        ip,
        previous_mac,
        observed_mac,
        learned_from,
        override_flag,
        applied,
        ..
    }) = out.get(0).copied()
    else {
        panic!("expected mapping change");
    };
    assert_eq!((ip, previous_mac, observed_mac), (HOST, MAC_A, MAC_B));
    assert_eq!(learned_from, LearnSource::NeighborAdvertisement);
    assert_eq!((override_flag, applied), (Some(true), true));
    assert_eq!(out.max_severity(), Some(Severity::Medium));
    let b = m.neighbor(&HOST).expect("bound");
    assert_eq!((b.mac, b.previous_mac, b.changed_at_ms, b.changes), (MAC_B, Some(MAC_A), Some(1_000), 1));

    // Back to A within the window: flip-flop.
    out.clear();
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 1_000 + 600_000, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::NeighborFlipFlop]);
    assert_eq!(out.max_severity(), Some(Severity::High));
}

#[test]
fn flip_flop_window_boundary_and_disable() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let claim_b = na(0x20, HOST, Some(MAC_B));
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    feed(&mut m, &POLICY, &claim_b, &meta(HOST, ALL_NODES, MAC_B), 1_000, &mut out);
    out.clear();
    // one millisecond past the window: plain mapping change
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 1_000 + 600_001, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::NeighborMappingChanged]);

    let mut off = mon_with(NdpMonitorConfig {
        flip_flop_window_ms: 0,
        ..NdpMonitorConfig::DEFAULT
    });
    out.clear();
    feed(&mut off, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    feed(&mut off, &POLICY, &claim_b, &meta(HOST, ALL_NODES, MAC_B), 1, &mut out);
    feed(&mut off, &POLICY, &NA_OVERRIDE, &na_meta(), 2, &mut out);
    assert_eq!(out.count_kind(FindingKind::NeighborMappingChanged), 2);
    assert!(!out.contains_kind(FindingKind::NeighborFlipFlop));
}

#[test]
fn non_override_claim_is_reported_but_not_applied() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    let weak = na(0x00, HOST, Some(MAC_B)); // O=0
    feed(&mut m, &POLICY, &weak, &meta(HOST, ALL_NODES, MAC_B), 10, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::NeighborMappingChanged {
            override_flag: Some(false),
            applied: false,
            ..
        }
    )));
    assert_eq!(m.neighbor(&HOST).expect("bound").mac, MAC_A);
}

#[test]
fn na_without_tlla_learns_nothing() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &na(0x20, HOST, None), &na_meta(), 0, &mut out);
    assert!(m.neighbor(&HOST).is_none());
    assert!(out.is_empty());
}

#[test]
fn solicitations_learn_source_mappings() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NS_SLLA, &meta(HOST_LL, HOST_SNM, MAC_A), 0, &mut out);
    assert_eq!(m.neighbor(&HOST_LL).map(|b| b.learned_from), Some(LearnSource::NeighborSolicitation));
    let mut m = mon();
    feed(&mut m, &POLICY, &RS_SLLA, &meta(HOST_LL, ALL_ROUTERS, MAC_A), 0, &mut out);
    assert_eq!(m.neighbor(&HOST_LL).map(|b| b.learned_from), Some(LearnSource::RouterSolicitation));
    assert!(out.is_empty());
    // An NS binds its *source* (HOST_LL), not the target. HOST_LL now
    // claimed by MAC_B via the SLLA option: change applied (no O flag in NS).
    let claim = ns(HOST, Some(MAC_B));
    feed(&mut m, &POLICY, &claim, &meta(HOST_LL, HOST_SNM, MAC_B), 5, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::NeighborMappingChanged {
            ip: HOST_LL,
            previous_mac: MAC_A,
            observed_mac: MAC_B,
            learned_from: LearnSource::NeighborSolicitation,
            override_flag: None,
            applied: true,
            ..
        }
    )));
    assert!(m.neighbor(&HOST).is_none());
    out.clear();
    feed(&mut m, &POLICY, &claim, &meta(HOST_LL, HOST_SNM, MAC_B), 6, &mut out);
    assert!(out.is_empty()); // same mapping refreshed
}

#[test]
fn link_layer_mismatch_on_and_off() {
    let mut out: Findings<8> = Findings::new();
    feed(&mut mon(), &POLICY, &NS_SLLA, &meta(HOST_LL, HOST_SNM, MAC_B), 0, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::LinkLayerMismatch {
            link_source: MAC_B,
            option_mac: MAC_A,
            ..
        }
    )));
    out.clear();
    feed(&mut mon(), &POLICY, &NS_SLLA, &meta(HOST_LL, HOST_SNM, MAC_A), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::LinkLayerMismatch));
    // without a link-layer source nothing can be compared
    out.clear();
    feed(&mut mon(), &POLICY, &NS_SLLA, &Ipv6Meta::new(HOST_LL, HOST_SNM, 255), 0, &mut out);
    assert!(!out.contains_kind(FindingKind::LinkLayerMismatch));
}

#[test]
fn stale_binding_boundary() {
    let mut m = mon_with(NdpMonitorConfig {
        neighbor_ttl_ms: 1_000,
        ..NdpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    let claim_b = na(0x20, HOST, Some(MAC_B));
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    feed(&mut m, &POLICY, &claim_b, &meta(HOST, ALL_NODES, MAC_B), 999, &mut out);
    assert_eq!(out.count_kind(FindingKind::NeighborMappingChanged), 1);
    out.clear();
    // last seen 999; at 999 + 1000 the binding is stale: silent replacement
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 1_999, &mut out);
    assert!(out.is_empty(), "{:?}", kinds(&out));
    assert_eq!(m.stats().stale_replacements, 1);
    assert_eq!(m.neighbor(&HOST).expect("bound").mac, MAC_A);
}

#[test]
fn neighbor_table_eviction() {
    let mut m: NdpMonitor<2, 1, 1, 1> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    let hosts = [
        Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 2),
        Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 3),
    ];
    for (i, h) in hosts.iter().enumerate() {
        let mac = MacAddr([0x02, 0, 0, 0, 1, u8::try_from(i).expect("small")]);
        let t = u64::try_from(i).expect("small") * 10;
        feed(&mut m, &POLICY, &na(0x20, *h, Some(mac)), &meta(*h, ALL_NODES, mac), t, &mut out);
    }
    assert_eq!(m.neighbors().count(), 2);
    assert_eq!(m.stats().neighbor_evictions, 1);
    assert_eq!(m.stats().neighbors_learned, 3);
    assert!(m.neighbor(&hosts[0]).is_none());
    assert!(out.is_empty());
}

// ----- DAD ---------------------------------------------------------------------------

fn dad_meta(mac: MacAddr) -> Ipv6Meta {
    meta(Ipv6Addr::UNSPECIFIED, HOST_SNM, mac)
}

#[test]
fn dad_probe_for_bound_address() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    // the owner re-probing its own address: nothing
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_A), 10, &mut out);
    assert!(out.is_empty());
    // another MAC probing it: address in use
    let mut m = mon();
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 0, &mut out);
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_B), 10, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::DadConflict {
            kind: DadConflictKind::AddressInUse,
            prober_mac: Some(MAC_B),
            other_mac: Some(MAC_A),
            ..
        }
    )));
    // DAD probes never create bindings
    assert_eq!(m.neighbor(&HOST).expect("bound").mac, MAC_A);
}

#[test]
fn dad_defended_window_boundary() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_B), 0, &mut out);
    assert!(out.is_empty());
    assert_eq!(m.dad_probes(), 1);
    // Defence exactly at the window end (inclusive).
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 3_000, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::DadConflict {
            kind: DadConflictKind::Defended,
            prober_mac: Some(MAC_B),
            other_mac: Some(MAC_A),
            ..
        }
    )));
    // One millisecond later the probe is no longer pending.
    let mut m = mon();
    out.clear();
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_B), 0, &mut out);
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 3_001, &mut out);
    assert!(!out.contains_kind(FindingKind::DadConflict));
    assert_eq!(m.expire(3_001), 1);
    assert_eq!(m.dad_probes(), 0);
}

#[test]
fn dad_simultaneous_probe() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_A), 0, &mut out);
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_A), 100, &mut out); // retransmission
    assert!(out.is_empty());
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_B), 200, &mut out);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::DadConflict {
            kind: DadConflictKind::SimultaneousProbe,
            prober_mac: Some(MAC_B),
            other_mac: Some(MAC_A),
            ..
        }
    )));
    assert_eq!(m.dad_probes(), 1);
}

#[test]
fn dad_table_eviction() {
    let mut m: NdpMonitor<2, 1, 1, 1> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_A), 0, &mut out);
    let other = ns(Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x0B), None);
    let other_snm = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 1, 0xFF00, 0x000B);
    feed(&mut m, &POLICY, &other, &meta(Ipv6Addr::UNSPECIFIED, other_snm, MAC_B), 10, &mut out);
    assert_eq!(m.dad_probes(), 1);
    assert_eq!(m.stats().dad_evictions, 1);
    // An expired probe slot is reused without counting an eviction.
    feed(&mut m, &POLICY, &NS_DAD, &dad_meta(MAC_A), 10_000, &mut out);
    assert_eq!(m.stats().dad_evictions, 1);
}

// ----- redirects -------------------------------------------------------------------

#[test]
fn redirect_from_known_and_unknown_router() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &REDIRECT, &meta(ROUTER, HOST, ROUTER_MAC), 0, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::RedirectFromUnknownRouter]);
    assert_eq!(out.max_severity(), Some(Severity::High));
    feed(&mut m, &POLICY, &basic_ra(0, &[]), &ra_meta(), 10, &mut out);
    out.clear();
    feed(&mut m, &POLICY, &REDIRECT, &meta(ROUTER, HOST, ROUTER_MAC), 20, &mut out);
    let Some(Finding::RedirectObserved {
        router,
        target,
        destination,
        ..
    }) = out.get(0).copied()
    else {
        panic!("expected RedirectObserved");
    };
    assert_eq!((router, target, destination), (ROUTER, ROUTER2, REMOTE));
    // With an allowlist only listed routers count as known.
    let routers = [AuthorizedRouter::new(ROUTER2)];
    let policy = NdpPolicy {
        authorized_routers: Some(&routers),
        ..NdpPolicy::DEFAULT
    };
    out.clear();
    feed(&mut m, &policy, &REDIRECT, &meta(ROUTER, HOST, ROUTER_MAC), 30, &mut out);
    assert!(out.contains_kind(FindingKind::RedirectFromUnknownRouter));
}

// ----- invalid / malformed / ignored ------------------------------------------------

#[test]
fn off_link_ra_is_reported_and_ignored() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let mut off_link = ra_meta();
    off_link.hop_limit = 64;
    let outcome = feed(&mut m, &POLICY, &RA_FULL, &off_link, 0, &mut out);
    assert_eq!(outcome, Outcome::Invalid(MessageType::RouterAdvertisement, Violation::HopLimit(64)));
    assert_eq!(kinds(&out), vec![FindingKind::Invalid]);
    assert_eq!(out.max_severity(), Some(Severity::High));
    assert_eq!(m.routers().count(), 0);
    assert_eq!(m.neighbors().count(), 0);
    assert_eq!(m.stats().invalid, 1);
}

#[test]
fn bad_checksum_is_invalid_unless_disabled() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let mut corrupted = seal(ROUTER, ALL_NODES, &RA_FULL);
    corrupted[2] ^= 0xFF; // can never keep the one's-complement sum at 0xffff
    let outcome = m.observe(&POLICY, &corrupted, &ra_meta(), 0, &mut out);
    assert_eq!(outcome, Outcome::Invalid(MessageType::RouterAdvertisement, Violation::ChecksumMismatch));
    let lenient = NdpPolicy {
        verify_checksum: false,
        ..NdpPolicy::DEFAULT
    };
    let outcome = m.observe(&lenient, &corrupted, &ra_meta(), 0, &mut out);
    assert_eq!(outcome, Outcome::Accepted(MessageType::RouterAdvertisement));
}

#[test]
fn malformed_and_ignored_messages() {
    let mut m = mon();
    let mut out: Findings<8> = Findings::new();
    let outcome = m.observe(&POLICY, &RA_FULL[..10], &ra_meta(), 0, &mut out);
    assert_eq!(outcome, Outcome::Malformed(Error::Truncated));
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::Malformed {
            icmp_type: 134,
            error: Error::Truncated,
            ..
        }
    )));
    out.clear();
    let echo = [128_u8, 0, 0, 0, 0, 1, 0, 1];
    assert_eq!(m.observe(&POLICY, &echo, &ra_meta(), 0, &mut out), Outcome::Ignored(128));
    assert!(out.is_empty());
    assert_eq!(m.observe(&POLICY, &[], &ra_meta(), 0, &mut out), Outcome::Malformed(Error::Truncated));
    let s = m.stats();
    assert_eq!((s.messages, s.malformed, s.ignored), (3, 2, 1));
}

#[test]
fn invalid_options_are_reported_and_skipped() {
    let mut m = mon();
    let mut out: Findings<16> = Findings::new();
    let bad_mtu = vec![0x05, 0x02, 0, 0, 0, 0, 0x05, 0xDC, 0, 0, 0, 0, 0, 0, 0, 0]; // length 2
    let group_slla = slla(MacAddr([0x33, 0x33, 0, 0, 0, 1]));
    let bad_dnssl = dnssl(600, b"\xC0\x0C");
    let msg = ra(64, 0, 1800, &[bad_mtu, group_slla, bad_dnssl]);
    let outcome = feed(&mut m, &POLICY, &msg, &meta(ROUTER, ALL_NODES, ROUTER_MAC), 0, &mut out);
    assert_eq!(outcome, Outcome::Accepted(MessageType::RouterAdvertisement));
    assert_eq!(out.count_kind(FindingKind::InvalidOption), 3);
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::InvalidOption {
            option_type: 5,
            error: Error::InvalidOptionLength { option_type: 5, length: 2 },
            ..
        }
    )));
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::InvalidOption {
            error: Error::InvalidLinkLayerAddress,
            ..
        }
    )));
    assert!(out.iter().any(|f| matches!(
        f,
        Finding::InvalidOption {
            option_type: 31,
            error: Error::InvalidDomainName,
            ..
        }
    )));
    assert_eq!(m.stats().invalid_options, 3);
    let r = m.router(&ROUTER).expect("tracked");
    assert_eq!(r.mtu, None);
    assert!(!r.has_dnssl());
}

// ----- tables and buffers --------------------------------------------------------------

#[test]
fn router_ttl_boundary() {
    let mut m = mon_with(NdpMonitorConfig {
        router_ttl_ms: 1_000,
        ..NdpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    let r = basic_ra(0, &[]);
    feed(&mut m, &POLICY, &r, &ra_meta(), 0, &mut out);
    out.clear();
    feed(&mut m, &POLICY, &r, &ra_meta(), 999, &mut out);
    assert!(!out.contains_kind(FindingKind::NewRouter));
    out.clear();
    feed(&mut m, &POLICY, &r, &ra_meta(), 1_999, &mut out); // last seen 999 + 1000
    assert!(out.contains_kind(FindingKind::NewRouter));
    assert_eq!(m.routers().count(), 1); // same slot reused, address unique
    assert_eq!(m.expire(2_998), 0);
    assert_eq!(m.expire(2_999), 1); // router forgotten (neighbour TTL is 0)
    assert_eq!(m.routers().count(), 0);
}

#[test]
fn router_table_eviction() {
    let mut m: NdpMonitor<4, 1, 2, 1> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &basic_ra(0, &[]), &ra_meta(), 0, &mut out);
    let r2 = ra(64, 0, 1800, &[slla(ROUTER2_MAC)]);
    feed(&mut m, &POLICY, &r2, &meta(ROUTER2, ALL_NODES, ROUTER2_MAC), 10, &mut out);
    assert_eq!(m.routers().count(), 1);
    assert_eq!(m.stats().router_evictions, 1);
    assert!(m.router(&ROUTER2).is_some());
    assert!(m.router(&ROUTER).is_none());
}

#[test]
fn findings_overflow_is_counted() {
    let mut m = mon();
    let mut out: Findings<1> = Findings::new();
    // New router + MTU below minimum = 2 findings into a 1-slot buffer.
    feed(&mut m, &POLICY, &basic_ra(0, &[mtu(1000)]), &ra_meta(), 0, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out.dropped(), 1);
}

#[test]
fn time_going_backwards_expires_nothing() {
    let mut m = mon_with(NdpMonitorConfig {
        neighbor_ttl_ms: 10,
        router_ttl_ms: 10,
        ..NdpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    feed(&mut m, &POLICY, &NA_OVERRIDE, &na_meta(), 1_000, &mut out);
    feed(&mut m, &POLICY, &basic_ra(0, &[]), &ra_meta(), 1_000, &mut out);
    assert_eq!(m.expire(0), 0);
    out.clear();
    feed(&mut m, &POLICY, &basic_ra(0, &[]), &ra_meta(), 5, &mut out);
    assert!(!out.contains_kind(FindingKind::NewRouter));
}
