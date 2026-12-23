//! Property tests. Addresses, prefixes and ports come from small pools so that
//! generated rules and flows actually interact.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use embedded_sec_flow_acl::{
    Action, Basis, Direction, Finding, Flow, IpProtocol, Ipv4Cidr, Ipv6Cidr, Net, PortRange,
    Relation, Rule, RuleMatch, RuleSet, Transport,
};
use proptest::prelude::*;
use proptest::sample::select;

const CAP: usize = 8;

const V4: [Ipv4Addr; 5] = [
    Ipv4Addr::new(0, 0, 0, 0),
    Ipv4Addr::new(192, 0, 2, 0),
    Ipv4Addr::new(192, 0, 2, 1),
    Ipv4Addr::new(192, 0, 2, 129),
    Ipv4Addr::new(255, 255, 255, 255),
];

const V6: [Ipv6Addr; 5] = [
    Ipv6Addr::UNSPECIFIED,
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
    Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201),
];

const PORTS: [u16; 7] = [0, 1, 22, 23, 1024, 65534, 65535];

fn action() -> impl Strategy<Value = Action> {
    select(vec![Action::Allow, Action::Deny])
}

fn direction() -> impl Strategy<Value = Direction> {
    select(vec![Direction::In, Direction::Out])
}

fn protocol() -> impl Strategy<Value = IpProtocol> {
    select(vec![IpProtocol::TCP, IpProtocol::UDP, IpProtocol::ICMP])
}

fn v4_net() -> impl Strategy<Value = Net> {
    (select(V4.to_vec()), select(vec![0u8, 1, 24, 25, 31, 32]))
        .prop_map(|(addr, prefix)| Net::V4(Ipv4Cidr::new_masked(addr, prefix).unwrap()))
}

fn v6_net() -> impl Strategy<Value = Net> {
    (select(V6.to_vec()), select(vec![0u8, 1, 32, 96, 127, 128]))
        .prop_map(|(addr, prefix)| Net::V6(Ipv6Cidr::new_masked(addr, prefix).unwrap()))
}

fn nets() -> impl Strategy<Value = (Net, Net)> {
    prop_oneof![
        Just((Net::Any, Net::Any)),
        (v4_net(), v4_net()),
        (v6_net(), v6_net()),
    ]
}

fn ports() -> impl Strategy<Value = PortRange> {
    prop_oneof![
        Just(PortRange::ANY),
        (select(PORTS.to_vec()), select(PORTS.to_vec()))
            .prop_map(|(a, b)| PortRange::new(a.min(b), a.max(b)).unwrap()),
    ]
}

fn rule() -> impl Strategy<Value = Rule> {
    (
        action(),
        proptest::option::of(direction()),
        proptest::option::of(protocol()),
        nets(),
        ports(),
        ports(),
    )
        .prop_map(|(action, direction, protocol, (src, dst), sport, dport)| {
            let mut builder = Rule::builder(action).src(src).dst(dst);
            if let Some(direction) = direction {
                builder = builder.direction(direction);
            }
            if let Some(protocol) = protocol {
                builder = builder.protocol(protocol);
                if protocol != IpProtocol::ICMP {
                    builder = builder.src_ports(sport).dst_ports(dport);
                }
            }
            builder.build().unwrap()
        })
}

fn addresses() -> impl Strategy<Value = (IpAddr, IpAddr)> {
    prop_oneof![
        (select(V4.to_vec()), select(V4.to_vec()))
            .prop_map(|(s, d)| (IpAddr::V4(s), IpAddr::V4(d))),
        (select(V6.to_vec()), select(V6.to_vec()))
            .prop_map(|(s, d)| (IpAddr::V6(s), IpAddr::V6(d))),
    ]
}

/// Protocol and both ports are always known.
fn full_transport() -> impl Strategy<Value = Transport> {
    (protocol(), select(PORTS.to_vec()), select(PORTS.to_vec()))
        .prop_map(|(protocol, src, dst)| Transport::Ports { protocol, src, dst })
}

fn any_transport() -> impl Strategy<Value = Transport> {
    prop_oneof![
        3 => full_transport(),
        1 => protocol().prop_map(Transport::Protocol),
        1 => Just(Transport::Unknown),
    ]
}

fn flow_with(transport: impl Strategy<Value = Transport>) -> impl Strategy<Value = Flow> {
    (direction(), addresses(), transport)
        .prop_map(|(direction, (src, dst), transport)| {
            Flow::new(direction, src, dst, transport).unwrap()
        })
}

fn build(default_action: Action, rules: &[Rule]) -> RuleSet<CAP> {
    let mut set: RuleSet<CAP> = RuleSet::new(default_action);
    for rule in rules {
        set.push(*rule).unwrap();
    }
    set
}

fn rules() -> impl Strategy<Value = Vec<Rule>> {
    proptest::collection::vec(rule(), 0..=CAP)
}

fn findings(set: &RuleSet<CAP>) -> Vec<Finding> {
    let mut out = Vec::new();
    set.analyze(|finding| out.push(finding));
    out
}

proptest! {
    /// If the analysis says A covers B, every flow matching B matches A, and a
    /// flow that may match B may match A.
    #[test]
    fn covers_implies_matches(
        a in rule(),
        b in rule(),
        flows in proptest::collection::vec(flow_with(any_transport()), 32),
    ) {
        if a.covers(&b) {
            for flow in &flows {
                match b.match_flow(flow) {
                    RuleMatch::Match => prop_assert_eq!(a.match_flow(flow), RuleMatch::Match),
                    RuleMatch::Undetermined => {
                        prop_assert_ne!(a.match_flow(flow), RuleMatch::NoMatch);
                    }
                    RuleMatch::NoMatch => {}
                }
            }
        }
    }

    /// Same property with B derived from A by narrowing, so that the premise
    /// always holds.
    #[test]
    fn narrowed_rule_is_covered(
        a in rule(),
        flow in flow_with(any_transport()),
        dir in direction(),
        port in select(PORTS.to_vec()),
    ) {
        let mut builder = Rule::builder(a.action())
            .src(a.src())
            .dst(a.dst())
            .direction(a.direction().unwrap_or(dir))
            .protocol(a.protocol().unwrap_or(IpProtocol::TCP))
            .src_ports(a.src_ports())
            .dst_ports(a.dst_ports());
        if a.dst_ports().contains(port) && a.protocol() != Some(IpProtocol::ICMP) {
            builder = builder.dst_ports(PortRange::single(port));
        }
        let b = builder.build().unwrap();
        prop_assert!(a.covers(&b));
        if b.match_flow(&flow) == RuleMatch::Match {
            prop_assert_eq!(a.match_flow(&flow), RuleMatch::Match);
        }
    }

    #[test]
    fn relation_is_antisymmetric_and_consistent(
        a in rule(),
        b in rule(),
        flow in flow_with(any_transport()),
    ) {
        let relation = a.relation(&b);
        prop_assert_eq!(b.relation(&a), relation.reverse());
        prop_assert_eq!(a.relation(&a), Relation::Equal);
        if relation == Relation::Disjoint {
            prop_assert!(
                a.match_flow(&flow) != RuleMatch::Match || b.match_flow(&flow) != RuleMatch::Match
            );
        }
        if relation == Relation::Equal {
            prop_assert_eq!(a.match_flow(&flow), b.match_flow(&flow));
        }
    }

    /// Reference model of first-match semantics for fully visible flows.
    #[test]
    fn evaluation_is_first_match(
        default_action in action(),
        list in rules(),
        flow in flow_with(full_transport()),
    ) {
        let set = build(default_action, &list);
        let verdict = set.evaluate(&flow);
        let first = list.iter().position(|r| r.match_flow(&flow) == RuleMatch::Match);
        prop_assert_eq!(verdict.matched_rule(), first);
        prop_assert_eq!(verdict.action(), first.map_or(default_action, |i| list[i].action()));
        prop_assert!(verdict.is_certain());
        prop_assert_eq!(set.evaluate(&flow), verdict);
    }

    /// With hidden ports or protocol, an allow is returned only if the flow is
    /// allowed for every sampled value of the hidden fields.
    #[test]
    fn allow_holds_for_every_hidden_value(
        default_action in action(),
        list in rules(),
        flow in flow_with(any_transport()),
        guesses in proptest::collection::vec(full_transport(), 32),
    ) {
        let set = build(default_action, &list);
        let verdict = set.evaluate(&flow);
        if let Some(index) = verdict.matched_rule() {
            prop_assert_eq!(list[index].match_flow(&flow), RuleMatch::Match);
        }
        if let Basis::PossibleDeny(index) = verdict.basis() {
            prop_assert_eq!(list[index].match_flow(&flow), RuleMatch::Undetermined);
            prop_assert_eq!(verdict.action(), Action::Deny);
        }
        for guess in guesses {
            let possible = match (flow.transport(), guess) {
                (Transport::Ports { .. }, _) => false,
                (Transport::Protocol(p), Transport::Ports { protocol, .. }) => p == protocol,
                _ => true,
            };
            if possible && verdict.is_certain() {
                let full = Flow::new(flow.direction(), flow.src(), flow.dst(), guess).unwrap();
                prop_assert_eq!(set.evaluate(&full).action(), verdict.action());
            }
        }
    }

    /// `Shadowed` rules never decide a fully visible flow.
    #[test]
    fn shadowed_rules_never_decide(
        list in rules(),
        flows in proptest::collection::vec(flow_with(full_transport()), 32),
    ) {
        let set = build(Action::Deny, &list);
        for finding in findings(&set) {
            if let Finding::Shadowed { rule, .. } = finding {
                for flow in &flows {
                    prop_assert_ne!(set.evaluate(flow).matched_rule(), Some(rule));
                }
            }
        }
    }

    /// Removing every `Redundant` rule at once keeps the action of every
    /// verdict, also for flows with hidden fields.
    #[test]
    fn redundant_rules_can_be_removed(
        default_action in action(),
        list in rules(),
        flows in proptest::collection::vec(flow_with(any_transport()), 32),
    ) {
        let set = build(default_action, &list);
        let redundant: Vec<usize> = findings(&set)
            .into_iter()
            .filter_map(|finding| match finding {
                Finding::Redundant { rule, .. } => Some(rule),
                _ => None,
            })
            .collect();
        let kept: Vec<Rule> = list
            .iter()
            .enumerate()
            .filter(|(index, _)| !redundant.contains(index))
            .map(|(_, rule)| *rule)
            .collect();
        let reduced = build(default_action, &kept);
        for flow in &flows {
            prop_assert_eq!(set.evaluate(flow).action(), reduced.evaluate(flow).action());
        }
    }

    #[test]
    fn display_round_trips(rule in rule()) {
        let parsed: RuleSet<1> = RuleSet::parse(&rule.to_string()).unwrap();
        prop_assert_eq!(parsed.get(0), Some(&rule));
    }

    #[test]
    fn parser_never_panics_on_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let text = String::from_utf8_lossy(&bytes);
        let _ = RuleSet::<CAP>::parse(&text);
    }

    /// Grammar-shaped input reaches deeper than random bytes.
    #[test]
    fn parser_never_panics_on_words(
        words in proptest::collection::vec(
            select(vec![
                "allow", "deny", "default", "dir", "in", "out", "any", "proto", "tcp", "udp",
                "300", "src", "dst", "192.0.2.0/24", "192.0.2.1/24", "2001:db8::/32", "::/0", "/",
                "sport", "dport", "0", "65535", "65536", "9-1", "1-9", "-", "#", "\n", "\r\n",
                "\t", "é",
            ]),
            0..40,
        ),
    ) {
        let text = words.join(" ");
        match RuleSet::<CAP>::parse(&text) {
            Ok(set) => prop_assert!(set.len() <= CAP),
            Err(error) => {
                let line = text.split('\n').nth(error.line - 1);
                prop_assert!(line.is_some_and(|l| error.column <= l.len()));
            }
        }
    }

    #[test]
    fn cidr_containment_matches_reference(
        addr in any::<u32>(),
        other in any::<u32>(),
        prefix in 0u8..=32,
    ) {
        let cidr = Ipv4Cidr::new_masked(Ipv4Addr::from(addr), prefix).unwrap();
        // Reference: the first `prefix` bits agree, computed in 64 bits so that a
        // shift by 32 is defined.
        let shift = 32 - u32::from(prefix);
        let expected = u64::from(addr) >> shift == u64::from(other) >> shift;
        prop_assert_eq!(cidr.contains(Ipv4Addr::from(other)), expected);
        prop_assert_eq!(Ipv4Cidr::new(cidr.network(), prefix), Ok(cidr));
    }
}
