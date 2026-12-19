//! Integration tests over the public API: window boundaries, deny
//! precedence, budget exhaustion, rate limiting, bucket table exhaustion and
//! `check` purity.

use core::net::{Ipv4Addr, Ipv6Addr};

use embedded_sec_scope_policy::{
    AuthorizationScope, BleAddrKind, BleAddress, Decision, DenyReason, DnsName, Ipv4Cidr,
    Ipv6Cidr, MacAddr, MacPrefix, Matcher, Operation, OperationBudget, OperationSet, RateLimit,
    ScopeEnforcer, Ssid, Target, TargetRule, ValidityWindow,
};
use proptest::prelude::*;

const DENIED_NOT_IN_SCOPE: Decision = Decision::Denied(DenyReason::NotInScope);

fn v4(a: u8, b: u8, c: u8, d: u8) -> Target<'static> {
    Target::Ipv4(Ipv4Addr::new(a, b, c, d))
}

#[test]
fn window_boundaries_are_inclusive() {
    let allow = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap()))];
    let budgets = [OperationBudget::new(Operation::PassiveObserve, 100, u64::MAX)];
    let w = ValidityWindow::new(1_000, 2_000).unwrap();
    let scope = AuthorizationScope::new("ENG-W", w, &allow, &[], &budgets).unwrap();
    let g: ScopeEnforcer<'_, 4> = ScopeEnforcer::new(scope);
    let t = v4(192, 0, 2, 1);
    let op = Operation::PassiveObserve;
    assert_eq!(g.check(&t, op, 0), Decision::Denied(DenyReason::NotYetValid));
    assert_eq!(g.check(&t, op, 999), Decision::Denied(DenyReason::NotYetValid));
    assert_eq!(g.check(&t, op, 1_000), Decision::Allowed);
    assert_eq!(g.check(&t, op, 2_000), Decision::Allowed);
    assert_eq!(g.check(&t, op, 2_001), Decision::Denied(DenyReason::Expired));
    assert_eq!(g.check(&t, op, u64::MAX), Decision::Denied(DenyReason::Expired));
}

#[test]
fn deny_takes_precedence_and_can_be_operation_specific() {
    let allow = [TargetRule::all_ops(Matcher::Ipv6(Ipv6Cidr::parse("2001:db8::/32").unwrap()))];
    let deny = [
        TargetRule::all_ops(Matcher::Ipv6(Ipv6Cidr::parse("2001:db8:1::/48").unwrap())),
        TargetRule::new(
            Matcher::Ipv6(Ipv6Cidr::parse("2001:db8:2::/48").unwrap()),
            OperationSet::of(Operation::ServiceProbe),
        ),
    ];
    let budgets = [
        OperationBudget::new(Operation::PassiveObserve, 100, u64::MAX),
        OperationBudget::new(Operation::ServiceProbe, 100, u64::MAX),
    ];
    let w = ValidityWindow::new(0, u64::MAX).unwrap();
    let scope = AuthorizationScope::new("ENG-D", w, &allow, &deny, &budgets).unwrap();
    let g: ScopeEnforcer<'_, 4> = ScopeEnforcer::new(scope);
    let a: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    let b: Ipv6Addr = "2001:db8:2::5".parse().unwrap();
    let c: Ipv6Addr = "2001:db8:3::5".parse().unwrap();
    let explicit = Decision::Denied(DenyReason::ExplicitlyDenied);
    assert_eq!(g.check(&Target::Ipv6(a), Operation::PassiveObserve, 0), explicit);
    assert_eq!(g.check(&Target::Ipv6(b), Operation::ServiceProbe, 0), explicit);
    assert_eq!(g.check(&Target::Ipv6(b), Operation::PassiveObserve, 0), Decision::Allowed);
    assert_eq!(g.check(&Target::Ipv6(c), Operation::ServiceProbe, 0), Decision::Allowed);
}

#[test]
fn ipv4_mapped_cannot_bypass_ipv4_deny() {
    let allow = [TargetRule::all_ops(Matcher::Ipv6(Ipv6Cidr::parse("::/0").unwrap()))];
    let deny = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.5/32").unwrap()))];
    let budgets = [OperationBudget::new(Operation::ActiveQuery, 10, u64::MAX)];
    let w = ValidityWindow::new(0, 10).unwrap();
    let scope = AuthorizationScope::new("ENG-M", w, &allow, &deny, &budgets).unwrap();
    let g: ScopeEnforcer<'_, 1> = ScopeEnforcer::new(scope);
    let mapped: Ipv6Addr = "::ffff:192.0.2.5".parse().unwrap();
    assert_eq!(
        g.check(&Target::Ipv6(mapped), Operation::ActiveQuery, 0),
        Decision::Denied(DenyReason::ExplicitlyDenied)
    );
}

#[test]
fn operation_budget_exhaustion() {
    let allow = [TargetRule::all_ops(Matcher::Mac(MacPrefix::oui([0x02, 0x00, 0x00])))];
    let budgets = [OperationBudget::new(Operation::ActiveQuery, 3, u64::MAX)];
    let w = ValidityWindow::new(0, 100).unwrap();
    let scope = AuthorizationScope::new("ENG-B", w, &allow, &[], &budgets).unwrap();
    let mut g: ScopeEnforcer<'_, 4> = ScopeEnforcer::new(scope);
    let t = Target::Mac(MacAddr([0x02, 0, 0, 0, 0, 0x01]));
    for _ in 0..3 {
        assert_eq!(g.consume(&t, Operation::ActiveQuery, 1, 0), Decision::Allowed);
    }
    assert_eq!(g.remaining_operations(Operation::ActiveQuery), Some(0));
    assert_eq!(
        g.consume(&t, Operation::ActiveQuery, 1, 0),
        Decision::Denied(DenyReason::OperationBudgetExhausted)
    );
    assert_eq!(g.usage(Operation::ActiveQuery).operations, 3);
    assert_eq!(g.denials(), 1);
    assert_eq!(g.remaining_operations(Operation::ServiceProbe), None);
}

#[test]
fn zero_operation_budget_denies() {
    let allow = [TargetRule::all_ops(Matcher::Mac(MacPrefix::oui([0x02, 0x00, 0x00])))];
    let budgets = [OperationBudget::new(Operation::ActiveQuery, 0, u64::MAX)];
    let w = ValidityWindow::new(0, 100).unwrap();
    let scope = AuthorizationScope::new("ENG-Z", w, &allow, &[], &budgets).unwrap();
    let g: ScopeEnforcer<'_, 4> = ScopeEnforcer::new(scope);
    let t = Target::Mac(MacAddr([0x02, 0, 0, 0, 0, 0x01]));
    assert_eq!(
        g.check(&t, Operation::ActiveQuery, 1),
        Decision::Denied(DenyReason::OperationBudgetExhausted)
    );
}

#[test]
fn byte_budget_and_overflow() {
    let allow = [TargetRule::all_ops(Matcher::DnsSuffix(DnsName::new("example.test").unwrap()))];
    let budgets = [OperationBudget::new(Operation::DataExport, 100, 1_000)];
    let w = ValidityWindow::new(0, 100).unwrap();
    let scope = AuthorizationScope::new("ENG-X", w, &allow, &[], &budgets).unwrap();
    let mut g: ScopeEnforcer<'_, 4> = ScopeEnforcer::new(scope);
    let t = Target::Dns(DnsName::new("sink.example.test").unwrap());
    let op = Operation::DataExport;
    assert_eq!(g.consume(&t, op, 0, 600), Decision::Allowed);
    assert_eq!(g.check_with_bytes(&t, op, 0, 400), Decision::Allowed);
    assert_eq!(
        g.consume(&t, op, 0, 401),
        Decision::Denied(DenyReason::ByteBudgetExhausted)
    );
    assert_eq!(
        g.consume(&t, op, 0, u64::MAX),
        Decision::Denied(DenyReason::ByteBudgetExhausted)
    );
    // Denials did not charge anything.
    assert_eq!(g.usage(op).bytes, 600);
    assert_eq!(g.usage(op).operations, 1);
    assert_eq!(g.consume(&t, op, 0, 400), Decision::Allowed);
    assert_eq!(
        g.consume(&t, op, 0, 1),
        Decision::Denied(DenyReason::ByteBudgetExhausted)
    );
    assert_eq!(g.consume(&t, op, 0, 0), Decision::Allowed);
}

#[test]
fn rate_limit_refills_per_target() {
    let allow = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap()))];
    let budgets = [OperationBudget::new(Operation::ServiceProbe, 1_000, u64::MAX)
        .with_rate(RateLimit::new(2, 1, 1_000).unwrap())];
    let w = ValidityWindow::new(0, u64::MAX).unwrap();
    let scope = AuthorizationScope::new("ENG-R", w, &allow, &[], &budgets).unwrap();
    let mut g: ScopeEnforcer<'_, 8> = ScopeEnforcer::new(scope);
    let a = v4(192, 0, 2, 1);
    let b = v4(192, 0, 2, 2);
    let op = Operation::ServiceProbe;
    let limited = Decision::Denied(DenyReason::RateLimited);

    assert_eq!(g.consume(&a, op, 0, 0), Decision::Allowed);
    assert_eq!(g.consume(&a, op, 0, 0), Decision::Allowed);
    assert_eq!(g.consume(&a, op, 0, 0), limited);
    // Another target has its own bucket.
    assert_eq!(g.consume(&b, op, 0, 0), Decision::Allowed);
    // Not a whole period yet.
    assert_eq!(g.consume(&a, op, 999, 0), limited);
    // One period: one token.
    assert_eq!(g.consume(&a, op, 1_000, 0), Decision::Allowed);
    assert_eq!(g.consume(&a, op, 1_000, 0), limited);
    // Clock going backwards does not refill.
    assert_eq!(g.consume(&a, op, 10, 0), limited);
    // Long idle: refilled to capacity (2), not more.
    assert_eq!(g.consume(&a, op, 100_000, 0), Decision::Allowed);
    assert_eq!(g.consume(&a, op, 100_000, 0), Decision::Allowed);
    assert_eq!(g.consume(&a, op, 100_000, 0), limited);
    assert_eq!(g.rate_buckets_in_use(), 2);
}

#[test]
fn rate_table_full_fails_closed_and_reclaims_full_buckets() {
    let allow = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap()))];
    let budgets = [OperationBudget::new(Operation::ActiveQuery, 1_000, u64::MAX)
        .with_rate(RateLimit::new(1, 1, 100).unwrap())];
    let w = ValidityWindow::new(0, u64::MAX).unwrap();
    let scope = AuthorizationScope::new("ENG-T", w, &allow, &[], &budgets).unwrap();
    let mut g: ScopeEnforcer<'_, 2> = ScopeEnforcer::new(scope);
    let op = Operation::ActiveQuery;
    assert_eq!(g.consume(&v4(192, 0, 2, 1), op, 0, 0), Decision::Allowed);
    assert_eq!(g.consume(&v4(192, 0, 2, 2), op, 0, 0), Decision::Allowed);
    assert_eq!(
        g.consume(&v4(192, 0, 2, 3), op, 50, 0),
        Decision::Denied(DenyReason::RateTableFull)
    );
    // After a full period the existing buckets are back at capacity and can
    // be reused for a new target.
    assert_eq!(g.consume(&v4(192, 0, 2, 3), op, 100, 0), Decision::Allowed);
    assert_eq!(g.rate_buckets_in_use(), 2);
}

#[test]
fn zero_bucket_capacity_denies_rate_limited_ops() {
    let allow = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap()))];
    let budgets = [
        OperationBudget::new(Operation::ActiveQuery, 10, u64::MAX)
            .with_rate(RateLimit::new(5, 1, 1).unwrap()),
        OperationBudget::new(Operation::PassiveObserve, 10, u64::MAX),
    ];
    let w = ValidityWindow::new(0, u64::MAX).unwrap();
    let scope = AuthorizationScope::new("ENG-0", w, &allow, &[], &budgets).unwrap();
    let mut g: ScopeEnforcer<'_, 0> = ScopeEnforcer::new(scope);
    let t = v4(192, 0, 2, 9);
    assert_eq!(
        g.consume(&t, Operation::ActiveQuery, 0, 0),
        Decision::Denied(DenyReason::RateTableFull)
    );
    assert_eq!(g.consume(&t, Operation::PassiveObserve, 0, 0), Decision::Allowed);
}

#[test]
fn check_never_mutates() {
    let allow = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap()))];
    let budgets = [OperationBudget::new(Operation::ActiveQuery, 1, 10)
        .with_rate(RateLimit::new(1, 1, 100).unwrap())];
    let w = ValidityWindow::new(0, u64::MAX).unwrap();
    let scope = AuthorizationScope::new("ENG-C", w, &allow, &[], &budgets).unwrap();
    let mut g: ScopeEnforcer<'_, 2> = ScopeEnforcer::new(scope);
    let t = v4(192, 0, 2, 1);
    for _ in 0..10 {
        assert_eq!(g.check_with_bytes(&t, Operation::ActiveQuery, 0, 10), Decision::Allowed);
    }
    assert_eq!(g.usage(Operation::ActiveQuery).operations, 0);
    assert_eq!(g.rate_buckets_in_use(), 0);
    assert_eq!(g.consume(&t, Operation::ActiveQuery, 0, 10), Decision::Allowed);
}

#[test]
fn link_layer_targets() {
    let ssid_bytes = b"lab-net";
    let ble = BleAddress::new(MacAddr([0xC2, 0, 0, 0, 0, 0x01]), BleAddrKind::Random);
    let allow = [
        TargetRule::new(
            Matcher::Bssid(MacPrefix::parse("02:00:00:00:00:00/24").unwrap()),
            OperationSet::of(Operation::PassiveObserve),
        ),
        TargetRule::new(
            Matcher::Ssid(Ssid::new(ssid_bytes).unwrap()),
            OperationSet::of(Operation::PassiveObserve),
        ),
        TargetRule::new(Matcher::Ble(ble), OperationSet::of(Operation::ActiveQuery)),
    ];
    let budgets = [
        OperationBudget::new(Operation::PassiveObserve, 10, u64::MAX),
        OperationBudget::new(Operation::ActiveQuery, 10, u64::MAX),
    ];
    let w = ValidityWindow::new(0, 10).unwrap();
    let scope = AuthorizationScope::new("ENG-L", w, &allow, &[], &budgets).unwrap();
    let g: ScopeEnforcer<'_, 2> = ScopeEnforcer::new(scope);
    let bssid = Target::Bssid(MacAddr([0x02, 0, 0, 0xAB, 0xCD, 0xEF]));
    assert_eq!(g.check(&bssid, Operation::PassiveObserve, 0), Decision::Allowed);
    assert_eq!(
        g.check(&bssid, Operation::ActiveQuery, 0),
        Decision::Denied(DenyReason::OperationNotAllowed)
    );
    // Same bytes as a station MAC: different kind, not in scope.
    let mac = Target::Mac(MacAddr([0x02, 0, 0, 0xAB, 0xCD, 0xEF]));
    assert_eq!(g.check(&mac, Operation::PassiveObserve, 0), DENIED_NOT_IN_SCOPE);
    let ssid = Target::Ssid(Ssid::new(b"lab-net").unwrap());
    assert_eq!(g.check(&ssid, Operation::PassiveObserve, 0), Decision::Allowed);
    assert_eq!(g.check(&Target::Ble(ble), Operation::ActiveQuery, 0), Decision::Allowed);
    let public = BleAddress::new(ble.addr, BleAddrKind::Public);
    assert_eq!(g.check(&Target::Ble(public), Operation::ActiveQuery, 0), DENIED_NOT_IN_SCOPE);
}

#[test]
fn dns_suffix_scope() {
    let allow = [TargetRule::all_ops(Matcher::DnsSuffix(DnsName::new("example.test").unwrap()))];
    let deny = [TargetRule::all_ops(Matcher::DnsExact(DnsName::new("prod.example.test").unwrap()))];
    let budgets = [OperationBudget::new(Operation::ActiveQuery, 10, u64::MAX)];
    let w = ValidityWindow::new(0, 10).unwrap();
    let scope = AuthorizationScope::new("ENG-N", w, &allow, &deny, &budgets).unwrap();
    let g: ScopeEnforcer<'_, 2> = ScopeEnforcer::new(scope);
    let op = Operation::ActiveQuery;
    let check = |name: &str| g.check(&Target::Dns(DnsName::new(name).unwrap()), op, 0);
    assert_eq!(check("example.test"), Decision::Allowed);
    assert_eq!(check("A.Example.Test."), Decision::Allowed);
    assert_eq!(check("badexample.test"), DENIED_NOT_IN_SCOPE);
    assert_eq!(check("example.test.evil"), DENIED_NOT_IN_SCOPE);
    assert_eq!(check("PROD.example.test"), Decision::Denied(DenyReason::ExplicitlyDenied));
    // Subdomains of an exact deny are not denied by it.
    assert_eq!(check("x.prod.example.test"), Decision::Allowed);
}

proptest! {
    #[test]
    fn parsers_never_panic(s in "\\PC{0,80}") {
        let _ = Ipv4Cidr::parse(&s);
        let _ = Ipv6Cidr::parse(&s);
        let _ = MacPrefix::parse(&s);
        let _ = MacAddr::parse(&s);
        let _ = DnsName::new(&s);
    }

    #[test]
    fn cidr_contains_matches_reference(addr in any::<u32>(), net in any::<u32>(), prefix in 0u8..=32) {
        let cidr = Ipv4Cidr::new_masked(Ipv4Addr::from(net), prefix).unwrap();
        let shift = 32 - u32::from(prefix);
        // Reference: compare the top `prefix` bits using u64 to avoid shift overflow.
        let expected = (u64::from(addr) >> shift) == (u64::from(net) >> shift);
        prop_assert_eq!(cidr.contains(Ipv4Addr::from(addr)), expected);
    }

    #[test]
    fn v6_contains_matches_reference(addr in any::<u128>(), net in any::<u128>(), prefix in 0u8..=128) {
        let cidr = Ipv6Cidr::new_masked(Ipv6Addr::from(net), prefix).unwrap();
        let shift = 128 - u32::from(prefix);
        let expected = addr.checked_shr(shift).unwrap_or(0) == net.checked_shr(shift).unwrap_or(0);
        prop_assert_eq!(cidr.contains(Ipv6Addr::from(addr)), expected);
    }

    #[test]
    fn consumption_never_exceeds_budget(times in proptest::collection::vec(0u64..10_000, 0..200)) {
        let allow = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap()))];
        let budgets = [OperationBudget::new(Operation::ActiveQuery, 50, u64::MAX)
            .with_rate(RateLimit::new(3, 1, 100).unwrap())];
        let w = ValidityWindow::new(0, u64::MAX).unwrap();
        let scope = AuthorizationScope::new("ENG-P", w, &allow, &[], &budgets).unwrap();
        let mut g: ScopeEnforcer<'_, 4> = ScopeEnforcer::new(scope);
        let mut allowed = 0u32;
        for (i, now) in times.iter().enumerate() {
            let t = v4(192, 0, 2, (i % 6) as u8);
            if g.consume(&t, Operation::ActiveQuery, *now, 1).is_allowed() {
                allowed += 1;
            }
        }
        prop_assert!(allowed <= 50);
        prop_assert_eq!(g.usage(Operation::ActiveQuery).operations, allowed);
        prop_assert_eq!(u64::from(allowed), g.usage(Operation::ActiveQuery).bytes);
    }
}
