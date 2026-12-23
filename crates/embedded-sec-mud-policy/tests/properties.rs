//! Property tests against an independent reference model.
//!
//! The model works on `Spec`, a description of an entry that belongs to this test. It is
//! two-valued: every fact is known. Unknown facts are checked by trying all their values.

use core::net::IpAddr;

use embedded_sec_mud_policy::{
    mud_url_authority, Ace, Acl, Action, Class, Direction, Flow, IpFamily, IpMatch, L4Match,
    Membership, MudFile, MudMatch, Network, Outcome, PortMatch, Resolver, SignatureStatus,
    Transport, DNS_CONTROLLER, NTP_CONTROLLER,
};
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;

const URL: &str = "https://lighting.example.com/bulb-a";
const DATE: &str = "2026-01-01T00:00:00Z";
const THING: &str = "192.0.2.10";
const PEERS: [&str; 3] = ["192.0.2.1", "192.0.2.200", "198.51.100.1"];
const NETS: [&str; 3] = ["192.0.2.0/25", "192.0.2.0/24", "0.0.0.0/0"];
const PORTS: [u16; 6] = [0, 53, 123, 443, 444, 65535];

/// Facts about the deployment, in this order: controller "urn:x", local networks, DNS name,
/// DNS controller, NTP controller.
const CLASSES: usize = 5;

#[derive(Debug, Clone, Copy)]
struct Spec {
    accept: bool,
    /// Index into the facts; only the first three are used by entries.
    class: Option<usize>,
    /// Index into `NETS`, for the peer.
    net: Option<usize>,
    /// 6 or 17.
    protocol: Option<u8>,
    /// Operator (0 eq, 1 neq, 2 lte, 3 gte) and port, for the peer's port.
    port: Option<(u8, u16)>,
    /// Used for TCP only.
    initiated: Option<Direction>,
}

/// A flow in which everything is known.
#[derive(Debug, Clone, Copy)]
struct Facts {
    direction: Direction,
    peer: usize,
    protocol: u8,
    thing_port: u16,
    peer_port: u16,
    initiator: Direction,
    member: [bool; CLASSES],
}

/// The reference model, written from the RFC text without a look at the crate's code.
fn permitted(specs: &[Spec], facts: &Facts) -> bool {
    // Which peers are in which of `NETS`, by hand.
    const IN_NET: [[bool; 3]; 3] = [
        [true, true, true],   // 192.0.2.1
        [false, true, true],  // 192.0.2.200
        [false, false, true], // 198.51.100.1
    ];
    for spec in specs {
        let mut matches = true;
        if let Some(class) = spec.class {
            matches &= facts.member[class];
        }
        if let Some(net) = spec.net {
            matches &= IN_NET[facts.peer][net];
        }
        if let Some(protocol) = spec.protocol {
            matches &= protocol == facts.protocol;
            if let Some((operator, port)) = spec.port {
                matches &= match operator {
                    0 => facts.peer_port == port,
                    1 => facts.peer_port != port,
                    2 => facts.peer_port <= port,
                    _ => facts.peer_port >= port,
                };
            }
            if let (6, Some(initiated)) = (protocol, spec.initiated) {
                matches &= initiated == facts.initiator;
            }
        }
        if matches {
            return spec.accept;
        }
    }
    let dns = facts.peer_port == 53 && facts.member[3];
    let ntp = facts.peer_port == 123 && facts.member[4];
    facts.protocol == 17 && (dns || ntp)
}

/// Builds the crate's entry for a spec. The peer is the destination of packets from the
/// device and the source of packets to it.
fn build(spec: &Spec, direction: Direction) -> Ace<'static> {
    let from = direction == Direction::FromDevice;
    let mut ip = IpMatch::new(IpFamily::V4);
    let mut use_ip = false;
    if let Some(net) = spec.net {
        let net: Network = NETS[net].parse().unwrap();
        ip = if from { ip.with_destination(net) } else { ip.with_source(net) };
        use_ip = true;
    }
    let mut mud = MudMatch::new();
    match spec.class {
        None => {}
        Some(0) => mud = mud.with_controller("urn:x"),
        Some(1) => mud = mud.with_local_networks(),
        Some(_) => {
            let name = "cloud.example.com";
            ip = if from { ip.with_destination_dns(name) } else { ip.with_source_dns(name) };
            use_ip = true;
        }
    }
    let action = if spec.accept { Action::Accept } else { Action::Drop };
    let mut ace = Ace::new("e", action).with_mud(mud);
    if use_ip {
        ace = ace.with_ip(ip);
    }
    let port = spec.port.map(|(operator, port)| match operator {
        0 => PortMatch::Eq(port),
        1 => PortMatch::Neq(port),
        2 => PortMatch::Lte(port),
        _ => PortMatch::Gte(port),
    });
    let (source, destination) = if from { (None, port) } else { (port, None) };
    match spec.protocol {
        Some(6) => ace.with_l4(L4Match::Tcp {
            source,
            destination,
            direction_initiated: spec.initiated,
        }),
        Some(_) => ace.with_l4(L4Match::Udp {
            source,
            destination,
        }),
        None => ace,
    }
}

struct Answers([Membership; CLASSES]);

impl Resolver for Answers {
    fn lookup(&self, class: Class<'_>, _: IpAddr) -> Membership {
        match class {
            Class::Controller("urn:x") => self.0[0],
            Class::LocalNetworks => self.0[1],
            Class::DnsName("cloud.example.com") => self.0[2],
            Class::Controller(DNS_CONTROLLER) => self.0[3],
            Class::Controller(NTP_CONTROLLER) => self.0[4],
            _ => Membership::Unknown,
        }
    }
}

/// `Some(permitted)` if the crate commits itself.
fn evaluate(
    specs: &[Spec],
    split: usize,
    flow: &Flow,
    answers: [Membership; CLASSES],
) -> Option<bool> {
    let direction = flow.direction()?;
    let aces: Vec<Ace<'static>> = specs.iter().map(|spec| build(spec, direction)).collect();
    // Spread the entries over two lists; the order stays the same.
    let (first, second) = aces.split_at(split.min(aces.len()));
    let acls = [Acl::new("b", None, second), Acl::new("a", None, first)];
    let file = MudFile::new(1, URL, DATE, true).with_acls(&acls);
    let file = match direction {
        Direction::FromDevice => file.with_from_device_policy(&["a", "b"]),
        Direction::ToDevice => file.with_to_device_policy(&["a", "b"]),
    };
    match file
        .evaluate(flow, &Answers(answers), SignatureStatus::NotVerified)
        .outcome()
    {
        Outcome::PermittedByFile(_) => Some(true),
        Outcome::NotPermittedByFile(_) => Some(false),
        Outcome::Undetermined { .. } => None,
    }
}

fn direction() -> impl Strategy<Value = Direction> {
    select(Direction::ALL.to_vec())
}

fn port() -> impl Strategy<Value = u16> {
    select(PORTS.to_vec())
}

fn protocol() -> impl Strategy<Value = u8> {
    select(vec![6u8, 17])
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        any::<bool>(),
        option::of(0..3usize),
        option::of(0..NETS.len()),
        option::of(protocol()),
        option::of((0..4u8, port())),
        option::of(direction()),
    )
        .prop_map(|(accept, class, net, protocol, port, initiated)| Spec {
            accept,
            class,
            net,
            protocol,
            port,
            initiated,
        })
}

fn specs() -> impl Strategy<Value = Vec<Spec>> {
    proptest::collection::vec(spec(), 0..6)
}

fn facts() -> impl Strategy<Value = Facts> {
    (
        direction(),
        0..PEERS.len(),
        protocol(),
        port(),
        port(),
        direction(),
        any::<[bool; CLASSES]>(),
    )
        .prop_map(
            |(direction, peer, protocol, thing_port, peer_port, initiator, member)| Facts {
                direction,
                peer,
                protocol,
                thing_port,
                peer_port,
                initiator,
                member,
            },
        )
}

/// How much of the transport was observed.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Seen {
    Everything,
    Protocol,
    Nothing,
}

fn observe(facts: &Facts, seen: Seen, initiator_seen: bool) -> Flow {
    let (thing_port, remote_port) = (facts.thing_port, facts.peer_port);
    let transport = match (seen, facts.protocol) {
        (Seen::Everything, 6) => Transport::Tcp {
            thing_port,
            remote_port,
        },
        (Seen::Everything, _) => Transport::Udp {
            thing_port,
            remote_port,
        },
        (Seen::Protocol, protocol) => Transport::Protocol(protocol),
        (Seen::Nothing, _) => Transport::Unknown,
    };
    let flow = Flow::new(
        THING.parse().unwrap(),
        PEERS[facts.peer].parse().unwrap(),
        transport,
    )
    .unwrap()
    .with_direction(facts.direction);
    if initiator_seen {
        flow.with_initiator(facts.initiator)
    } else {
        flow
    }
}

fn known(member: bool) -> Membership {
    if member {
        Membership::Member
    } else {
        Membership::NotMember
    }
}

proptest! {
    /// With every fact known the crate always commits itself and agrees with the model.
    #[test]
    fn agrees_with_the_reference_model(
        specs in specs(),
        split in 0..6usize,
        facts in facts(),
    ) {
        let flow = observe(&facts, Seen::Everything, true);
        let result = evaluate(&specs, split, &flow, facts.member.map(known));
        prop_assert_eq!(result, Some(permitted(&specs, &facts)));
    }

    /// With facts hidden, a definite outcome equals the model's result for every possible
    /// value of the hidden facts. In particular, nothing unresolved is silently allowed or
    /// denied.
    #[test]
    fn definite_outcomes_hold_for_every_completion(
        specs in specs(),
        split in 0..6usize,
        facts in facts(),
        hidden in any::<[bool; CLASSES]>(),
        seen in select(vec![Seen::Everything, Seen::Protocol, Seen::Nothing]),
        initiator_seen in any::<bool>(),
    ) {
        let flow = observe(&facts, seen, initiator_seen);
        let mut answers = facts.member.map(known);
        for (answer, hidden) in answers.iter_mut().zip(hidden) {
            if hidden {
                *answer = Membership::Unknown;
            }
        }
        if let Some(result) = evaluate(&specs, split, &flow, answers) {
            let protocols = if seen == Seen::Nothing { vec![6, 17] } else { vec![facts.protocol] };
            let ports = if seen == Seen::Everything { vec![facts.peer_port] } else { PORTS.to_vec() };
            let initiators = if initiator_seen { vec![facts.initiator] } else { Direction::ALL.to_vec() };
            for bits in 0..(1u32 << CLASSES) {
                let mut member = facts.member;
                for (index, value) in member.iter_mut().enumerate() {
                    if hidden[index] {
                        *value = (bits >> index) & 1 == 1;
                    }
                }
                for &protocol in &protocols {
                    for &peer_port in &ports {
                        for &initiator in &initiators {
                            let completed = Facts { protocol, peer_port, initiator, member, ..facts };
                            prop_assert_eq!(result, permitted(&specs, &completed), "{:?}", completed);
                        }
                    }
                }
            }
        }
    }

    /// Arbitrary text (line breaks included), numbers and defective entries.
    #[test]
    fn arbitrary_files_never_panic(
        version in any::<u32>(),
        url in "(?s).{0,24}",
        date in "(?s).{0,24}",
        names in proptest::collection::vec("(?s).{0,12}", 6),
        hours in any::<u32>(),
        ports in any::<(u16, u16)>(),
        numbers in any::<(u8, u8)>(),
        direction in direction(),
        supported in any::<bool>(),
    ) {
        let [list, class, dns, info, node, extension] = names.as_slice() else {
            return Err(TestCaseError::fail("six names"));
        };
        let ip = IpMatch::new(IpFamily::V6)
            .with_protocol(numbers.0)
            .with_source_dns(dns)
            .with_destination_dns(class);
        let range = Some(PortMatch::Range { lower: ports.0, upper: ports.1 });
        let aces = [
            Ace::new(node, Action::from_yang(node)).with_l4(L4Match::Tcp {
                source: range,
                destination: range,
                direction_initiated: Some(direction),
            }),
            Ace::new(node, Action::Drop)
                .with_ip(ip)
                .with_mud(MudMatch::new().with_manufacturer(class).with_same_manufacturer())
                .with_unsupported_match(node),
        ];
        let acls = [Acl::new(list, None, &aces)];
        let policy = [list.as_str(), class.as_str()];
        let extensions = [extension.as_str()];
        let file = MudFile::new(version, &url, &date, supported)
            .with_signature(class)
            .with_cache_validity(hours)
            .with_systeminfo(info)
            .with_extensions(&extensions)
            .with_from_device_policy(&policy)
            .with_to_device_policy(&policy)
            .with_acls(&acls);

        file.analyze(|finding| {
            // Names are escaped, so a finding is always one line.
            assert!(!finding.to_string().contains('\n'));
        });
        // The version of an arbitrary file is hardly ever 1.
        for version in [version, 1] {
            let mut file = file;
            file.mud_version = version;
            for transport in [Transport::Unknown, Transport::Protocol(numbers.1), Transport::Tcp {
                thing_port: ports.1,
                remote_port: ports.0,
            }] {
                let flow = Flow::new(
                    "2001:db8::1".parse().unwrap(),
                    "2001:db8::2".parse().unwrap(),
                    transport,
                )
                .unwrap()
                .with_direction(direction);
                for answer in [Membership::Member, Membership::NotMember, Membership::Unknown] {
                    let evaluation =
                        file.evaluate(&flow, &Answers([answer; CLASSES]), SignatureStatus::NotVerified);
                    prop_assert!(evaluation.to_string().contains("not verified"));
                }
            }
        }
        let _ = url.parse::<Network>();
    }

    /// An authority is a part of the URL and never contains a delimiter.
    #[test]
    fn authorities_are_clean(url in "(https://|HTTPS://|http://)?[a-c.:@/?#\\\\ é-]{0,12}") {
        if let Some(authority) = mud_url_authority(&url) {
            prop_assert!(url.contains(authority));
            prop_assert!(!authority.is_empty());
            prop_assert!(!authority.contains(['/', '?', '#', '@', '\\', ' ', 'é']));
        }
    }

    /// Prefix containment against a bit-by-bit comparison.
    #[test]
    fn containment_is_a_common_prefix(a in any::<u128>(), flip in 0..128u32, prefix in 0..=128u8) {
        let base = IpAddr::V6(core::net::Ipv6Addr::from(a));
        let other = IpAddr::V6(core::net::Ipv6Addr::from(a ^ (1u128 << flip)));
        let network = Network::new(base, prefix).unwrap();
        prop_assert!(network.contains(base));
        // The highest bit is bit 127; the addresses share 127 - flip leading bits.
        prop_assert_eq!(network.contains(other), u32::from(prefix) <= 127 - flip);
        prop_assert_eq!(network.to_string().parse::<Network>(), Ok(network));
    }
}
