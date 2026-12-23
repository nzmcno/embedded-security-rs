//! First-match evaluation through the public API. Addresses are from the
//! documentation ranges (RFC 5737, RFC 3849).

use embedded_sec_flow_acl::{
    Action, Basis, Direction, Flow, IpProtocol, RuleSet, Transport, Verdict,
};

fn set(text: &str) -> RuleSet<16> {
    RuleSet::parse(text).unwrap()
}

fn flow(direction: Direction, src: &str, dst: &str, transport: Transport) -> Flow {
    Flow::new(direction, src.parse().unwrap(), dst.parse().unwrap(), transport).unwrap()
}

fn inbound(src: &str, transport: Transport) -> Flow {
    flow(Direction::In, src, "192.0.2.1", transport)
}

const TCP_NO_PORTS: Transport = Transport::Protocol(IpProtocol::TCP);

#[track_caller]
fn expect(verdict: Verdict, action: Action, basis: Basis, certain: bool) {
    assert_eq!(
        (verdict.action(), verdict.basis(), verdict.is_certain()),
        (action, basis, certain)
    );
}

#[test]
fn first_match_wins_and_index_is_returned() {
    let policy = set("default deny\n\
         allow dir in proto tcp src 198.51.100.0/24 dport 22\n\
         deny dir in proto tcp dport 22\n\
         allow dir in proto tcp dport 1-1023\n");
    let admin = inbound("198.51.100.7", Transport::tcp(50_000, 22));
    expect(policy.evaluate(&admin), Action::Allow, Basis::Rule(0), true);
    assert_eq!(policy.evaluate(&admin).matched_rule(), Some(0));

    let other = inbound("203.0.113.7", Transport::tcp(50_000, 22));
    expect(policy.evaluate(&other), Action::Deny, Basis::Rule(1), true);

    let web = inbound("203.0.113.7", Transport::tcp(50_000, 80));
    expect(policy.evaluate(&web), Action::Allow, Basis::Rule(2), true);

    let high = inbound("203.0.113.7", Transport::tcp(50_000, 1024));
    expect(policy.evaluate(&high), Action::Deny, Basis::Default, true);
    assert_eq!(policy.evaluate(&high).matched_rule(), None);
}

#[test]
fn default_action_applies_without_rules() {
    let f = inbound("203.0.113.7", Transport::udp(1, 2));
    for action in [Action::Allow, Action::Deny] {
        let empty: RuleSet<4> = RuleSet::new(action);
        expect(empty.evaluate(&f), action, Basis::Default, true);
    }
}

#[test]
fn direction_and_protocol_are_checked() {
    let policy = set("allow dir out proto udp dport 53");
    let query = Transport::udp(40_000, 53);
    let out = flow(Direction::Out, "192.0.2.1", "198.51.100.53", query);
    assert_eq!(policy.evaluate(&out).action(), Action::Allow);
    let same_but_in = flow(Direction::In, "192.0.2.1", "198.51.100.53", query);
    assert_eq!(policy.evaluate(&same_but_in).action(), Action::Deny);
    let tcp = Transport::tcp(40_000, 53);
    let over_tcp = flow(Direction::Out, "192.0.2.1", "198.51.100.53", tcp);
    assert_eq!(policy.evaluate(&over_tcp).action(), Action::Deny);
}

#[test]
fn port_edges() {
    let lowest = set("allow proto tcp dport 0");
    let highest = set("allow proto tcp dport 65535");
    for (port, low, high) in [
        (0, Action::Allow, Action::Deny),
        (1, Action::Deny, Action::Deny),
        (65534, Action::Deny, Action::Deny),
        (65535, Action::Deny, Action::Allow),
    ] {
        let f = inbound("203.0.113.7", Transport::tcp(1, port));
        assert_eq!(lowest.evaluate(&f).action(), low, "port {port}");
        assert_eq!(highest.evaluate(&f).action(), high, "port {port}");
    }
}

#[test]
fn protocols_without_ports_are_certain() {
    let policy = set("allow proto icmp\ndeny proto tcp dport 23\nallow proto 47");
    let ping = inbound("203.0.113.7", Transport::Protocol(IpProtocol::ICMP));
    expect(policy.evaluate(&ping), Action::Allow, Basis::Rule(0), true);
    let gre = inbound("203.0.113.7", Transport::Protocol(IpProtocol(47)));
    expect(policy.evaluate(&gre), Action::Allow, Basis::Rule(2), true);
}

#[test]
fn hidden_ports_never_match_an_allow_that_names_ports() {
    let policy = set("allow proto tcp dport 443");
    let fragment = inbound("203.0.113.7", TCP_NO_PORTS);
    // Denied by default, but the allow could not be excluded.
    expect(policy.evaluate(&fragment), Action::Deny, Basis::Default, false);

    let policy = set("allow proto tcp dport 443\ndeny proto tcp");
    expect(policy.evaluate(&fragment), Action::Deny, Basis::Rule(1), false);

    // `0-65535` is the same constraint as `any`: it names no port.
    let policy = set("allow proto tcp dport 0-65535");
    expect(policy.evaluate(&fragment), Action::Allow, Basis::Rule(0), true);
}

#[test]
fn hidden_ports_do_not_slip_past_a_deny_that_names_ports() {
    let fragment = inbound("203.0.113.7", TCP_NO_PORTS);
    let policy = set("deny proto tcp dport 23\nallow proto tcp");
    expect(policy.evaluate(&fragment), Action::Deny, Basis::PossibleDeny(0), false);
    assert_eq!(policy.evaluate(&fragment).matched_rule(), None);

    let policy = set("default allow\ndeny proto tcp dport 23\ndeny proto tcp dport 445");
    expect(policy.evaluate(&fragment), Action::Deny, Basis::PossibleDeny(0), false);

    // A deny for another protocol or address is excluded, not undetermined.
    let policy = set("deny proto udp dport 53\n\
         deny src 198.51.100.0/24 proto tcp dport 23\n\
         allow proto tcp");
    expect(policy.evaluate(&fragment), Action::Allow, Basis::Rule(2), true);
}

#[test]
fn allow_before_a_possible_deny_is_certain() {
    let fragment = inbound("203.0.113.7", TCP_NO_PORTS);
    let policy = set("allow proto tcp\ndeny proto tcp dport 23");
    expect(policy.evaluate(&fragment), Action::Allow, Basis::Rule(0), true);
}

#[test]
fn unknown_protocol_is_undetermined_for_rules_that_name_one() {
    let opaque = inbound("203.0.113.7", Transport::Unknown);
    let policy = set("deny proto tcp\nallow");
    expect(policy.evaluate(&opaque), Action::Deny, Basis::PossibleDeny(0), false);
    let policy = set("allow proto tcp");
    expect(policy.evaluate(&opaque), Action::Deny, Basis::Default, false);
    let policy = set("allow src 203.0.113.0/24");
    expect(policy.evaluate(&opaque), Action::Allow, Basis::Rule(0), true);
}

#[test]
fn ipv4_mapped_flow_bypasses_ipv4_rules_until_canonicalised() {
    let policy = set("default allow\ndeny src 203.0.113.0/24");
    let mapped = flow(
        Direction::In,
        "::ffff:203.0.113.7",
        "::ffff:192.0.2.1",
        Transport::tcp(1, 80),
    );
    assert!(mapped.has_ipv4_mapped_address());
    expect(policy.evaluate(&mapped), Action::Allow, Basis::Default, true);

    let canonical = mapped.canonical().unwrap();
    expect(policy.evaluate(&canonical), Action::Deny, Basis::Rule(0), true);

    // The other option: an explicit IPv6 rule for the mapped range.
    let explicit = set("default allow\ndeny src ::ffff:0:0/96");
    expect(explicit.evaluate(&mapped), Action::Deny, Basis::Rule(0), true);
}

#[test]
fn rules_without_addresses_cover_both_ip_versions() {
    let policy = set("allow proto tcp dport 80\nallow src ::/0 proto udp");
    let web = Transport::tcp(1, 80);
    let v4 = flow(Direction::In, "203.0.113.7", "192.0.2.1", web);
    let v6 = flow(Direction::In, "2001:db8::7", "2001:db8::1", web);
    assert_eq!(policy.evaluate(&v4).matched_rule(), Some(0));
    assert_eq!(policy.evaluate(&v6).matched_rule(), Some(0));
    let dns = Transport::udp(1, 53);
    let v4 = flow(Direction::In, "203.0.113.7", "192.0.2.1", dns);
    let v6 = flow(Direction::In, "2001:db8::7", "2001:db8::1", dns);
    assert_eq!(policy.evaluate(&v4).matched_rule(), None);
    assert_eq!(policy.evaluate(&v6).matched_rule(), Some(1));
}
