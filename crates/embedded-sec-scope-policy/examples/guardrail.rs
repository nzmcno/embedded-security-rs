//! Builds a synthetic engagement scope and runs a few requests through the
//! enforcer, printing each decision.
//!
//! Experimental: authored, never run. Uses documentation address ranges
//! (RFC 5737, RFC 3849) and the reserved `.test` domain (RFC 2606).

use core::net::Ipv4Addr;

use embedded_sec_scope_policy::{
    AuthorizationScope, DnsName, Ipv4Cidr, Ipv6Cidr, MacAddr, MacPrefix, Matcher, Operation,
    OperationBudget, OperationSet, RateLimit, ScopeEnforcer, Target, TargetRule, ValidityWindow,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let allow = [
        TargetRule::new(
            Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24")?),
            OperationSet::of(Operation::PassiveObserve)
                .with(Operation::ActiveQuery)
                .with(Operation::ServiceProbe),
        ),
        TargetRule::new(
            Matcher::Ipv6(Ipv6Cidr::parse("2001:db8::/32")?),
            OperationSet::of(Operation::PassiveObserve),
        ),
        TargetRule::new(
            Matcher::Bssid(MacPrefix::parse("02:00:00:00:00:00/24")?),
            OperationSet::of(Operation::PassiveObserve),
        ),
        TargetRule::new(
            Matcher::DnsSuffix(DnsName::new("lab.example.test")?),
            OperationSet::of(Operation::ActiveQuery),
        ),
    ];
    let deny = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.1/32")?))];
    let budgets = [
        OperationBudget::new(Operation::PassiveObserve, 10_000, u64::MAX),
        OperationBudget::new(Operation::ActiveQuery, 100, 64 * 1024),
        OperationBudget::new(Operation::ServiceProbe, 20, 16 * 1024)
            .with_rate(RateLimit::new(2, 1, 1_000)?),
    ];
    let window = ValidityWindow::new(1_000, 3_600_000)?;
    let scope = AuthorizationScope::new("ENG-EXAMPLE-01", window, &allow, &deny, &budgets)?;
    let mut guard: ScopeEnforcer<'_, 32> = ScopeEnforcer::new(scope);

    let host = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 20));
    let gateway = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 1));
    let outside = Target::Ipv4(Ipv4Addr::new(198, 51, 100, 7));
    let ap = Target::Bssid(MacAddr::parse("02:00:00:12:34:56")?);
    let name = Target::Dns(DnsName::new("printer.lab.example.test")?);

    let requests = [
        (&host, Operation::ServiceProbe, 2_000, 512),
        (&host, Operation::ServiceProbe, 2_010, 512),
        (&host, Operation::ServiceProbe, 2_020, 512),
        (&gateway, Operation::PassiveObserve, 2_030, 0),
        (&outside, Operation::PassiveObserve, 2_040, 0),
        (&ap, Operation::PassiveObserve, 2_050, 0),
        (&ap, Operation::ServiceProbe, 2_060, 0),
        (&name, Operation::ActiveQuery, 2_070, 64),
        (&host, Operation::PassiveObserve, 999, 0),
    ];
    for (target, op, now, bytes) in requests {
        let decision = guard.consume(target, op, now, bytes);
        println!("t={now:>5} {op:?} -> {decision:?}");
    }
    println!("denials: {}", guard.denials());
    Ok(())
}
