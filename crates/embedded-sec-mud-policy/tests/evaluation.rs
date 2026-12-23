//! Evaluation of flows through the public API. Expected outcomes follow from RFC 8520
//! sections 2, 4, 5, 8 and Appendix A. All names and addresses are reserved for documentation.

use core::net::IpAddr;

use embedded_sec_mud_policy::{
    Ace, Acl, AclType, Action, Basis, Class, ClassEntry, ClassTable, Defect, Direction, EntryRef,
    Flow, IpFamily, IpMatch, L4Match, Limit, Membership, MudFile, MudMatch, Network, Outcome,
    PortMatch, Reason, Resolver, SignatureStatus, Transport, DNS_CONTROLLER, MAX_ACES,
    NTP_CONTROLLER,
};
use Direction::{FromDevice, ToDevice};

const URL: &str = "https://lighting.example.com/bulb-a";
const HTTPS: Option<PortMatch> = Some(PortMatch::Eq(443));

/// Same structure as the example in RFC 8520 section 9: IPv6, one cloud service on TCP 443,
/// connections opened by the Thing.
const TO_ACES: &[Ace<'static>] = &[Ace::new("cloud-to", Action::Accept)
    .with_ip(
        IpMatch::new(IpFamily::V6)
            .with_source_dns("cloud.example.com")
            .with_protocol(6),
    )
    .with_l4(L4Match::Tcp {
        source: HTTPS,
        destination: None,
        direction_initiated: Some(FromDevice),
    })];
const FROM_ACES: &[Ace<'static>] = &[Ace::new("cloud-from", Action::Accept)
    .with_ip(
        IpMatch::new(IpFamily::V6)
            .with_destination_dns("cloud.example.com")
            .with_protocol(6),
    )
    .with_l4(L4Match::Tcp {
        source: None,
        destination: HTTPS,
        direction_initiated: Some(FromDevice),
    })];
const BULB_ACLS: &[Acl<'static>] = &[
    Acl::new("bulb-v6to", Some(AclType::Ipv6), TO_ACES),
    Acl::new("bulb-v6fr", Some(AclType::Ipv6), FROM_ACES),
];
const BULB: MudFile<'static> = MudFile::new(1, URL, "2026-01-28T11:20:51+01:00", true)
    .with_cache_validity(48)
    .with_systeminfo("Example light bulb")
    .with_from_device_policy(&["bulb-v6fr"])
    .with_to_device_policy(&["bulb-v6to"])
    .with_acls(BULB_ACLS);

const THING4: &str = "192.0.2.10";
const PEER4: &str = "198.51.100.5";
const THING6: &str = "2001:db8:1::10";
const PEER6: &str = "2001:db8:2::5";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn net(text: &str) -> Network {
    text.parse().unwrap()
}

fn tcp(remote_port: u16) -> Transport {
    Transport::Tcp {
        thing_port: 50_000,
        remote_port,
    }
}

fn udp(remote_port: u16) -> Transport {
    Transport::Udp {
        thing_port: 50_000,
        remote_port,
    }
}

fn flow4(direction: Direction, transport: Transport) -> Flow {
    Flow::new(ip(THING4), ip(PEER4), transport)
        .unwrap()
        .with_direction(direction)
}

fn flow6(direction: Direction, transport: Transport) -> Flow {
    Flow::new(ip(THING6), ip(PEER6), transport)
        .unwrap()
        .with_direction(direction)
}

/// Gives the same answer for every class except the DNS and NTP controllers, which have no
/// members.
struct Always(Membership);

impl Resolver for Always {
    fn lookup(&self, class: Class<'_>, _: IpAddr) -> Membership {
        match class {
            Class::Controller(DNS_CONTROLLER | NTP_CONTROLLER) => Membership::NotMember,
            _ => self.0,
        }
    }
}

const YES: Always = Always(Membership::Member);
const NO: Always = Always(Membership::NotMember);
const UNKNOWN: Always = Always(Membership::Unknown);

fn outcome<'a>(file: &MudFile<'a>, flow: &Flow, resolver: &impl Resolver) -> Outcome<'a> {
    file.evaluate(flow, resolver, SignatureStatus::NotVerified)
        .outcome()
}

/// Evaluates against a file in which both policies consist of `aces` in one untyped list.
fn check<'a>(aces: &'a [Ace<'a>], flow: &Flow, resolver: &impl Resolver) -> Outcome<'a> {
    // Outcomes borrow from the file, so the list has to outlive this function. A test may leak it.
    let acls: &'a [Acl<'a>] = Box::leak(Box::new([Acl::new("both", None, aces)]));
    let file = MudFile::new(1, URL, "2026-01-01T00:00:00Z", true)
        .with_from_device_policy(&["both"])
        .with_to_device_policy(&["both"])
        .with_acls(acls);
    outcome(&file, flow, resolver)
}

const fn entry(ace: usize) -> EntryRef {
    EntryRef { acl: 0, ace }
}

fn permitted(ace: usize) -> Outcome<'static> {
    Outcome::PermittedByFile(Basis::Entry(entry(ace)))
}

fn dropped(ace: usize) -> Outcome<'static> {
    Outcome::NotPermittedByFile(Basis::Entry(entry(ace)))
}

const NOT_LISTED: Outcome<'static> = Outcome::NotPermittedByFile(Basis::NotListed);

fn open(reason: Reason<'_>, ace: usize) -> Outcome<'_> {
    Outcome::Undetermined {
        reason,
        entry: Some(entry(ace)),
    }
}

#[test]
fn rfc_example_structure() {
    let cloud = [net("2001:db8:2::/64")];
    let entries = [
        ClassEntry::new(Class::DnsName("cloud.example.com"), &cloud),
        ClassEntry::new(Class::Controller(DNS_CONTROLLER), &[]),
        ClassEntry::new(Class::Controller(NTP_CONTROLLER), &[]),
    ];
    let resolver = ClassTable::new(&entries);

    let request = flow6(FromDevice, tcp(443)).with_initiator(FromDevice);
    assert_eq!(
        outcome(&BULB, &request, &resolver),
        Outcome::PermittedByFile(Basis::Entry(EntryRef { acl: 1, ace: 0 }))
    );
    let reply = flow6(ToDevice, tcp(443)).with_initiator(FromDevice);
    assert_eq!(
        outcome(&BULB, &reply, &resolver),
        Outcome::PermittedByFile(Basis::Entry(EntryRef { acl: 0, ace: 0 }))
    );

    // Another port, another host, another protocol, the other IP version.
    let other_host = Flow::new(ip(THING6), ip("2001:db8:3::1"), tcp(443))
        .unwrap()
        .with_direction(FromDevice)
        .with_initiator(FromDevice);
    for flow in [
        flow6(FromDevice, tcp(80)).with_initiator(FromDevice),
        flow6(FromDevice, udp(443)),
        other_host,
        flow4(FromDevice, tcp(443)).with_initiator(FromDevice),
    ] {
        assert_eq!(outcome(&BULB, &flow, &resolver), NOT_LISTED, "{flow:?}");
    }
}

#[test]
fn direction_initiated_in_both_directions() {
    // Opened by the peer: neither direction is covered.
    for direction in Direction::ALL {
        let flow = flow6(direction, tcp(443)).with_initiator(ToDevice);
        assert_eq!(outcome(&BULB, &flow, &YES), NOT_LISTED);
    }
    // Not observed who opened it.
    for (direction, acl) in [(ToDevice, 0), (FromDevice, 1)] {
        assert_eq!(
            outcome(&BULB, &flow6(direction, tcp(443)), &YES),
            Outcome::Undetermined {
                reason: Reason::Initiator,
                entry: Some(EntryRef { acl, ace: 0 })
            }
        );
    }

    // A device that accepts connections, such as a printer.
    let server = [Ace::new("server", Action::Accept).with_l4(L4Match::Tcp {
        source: None,
        destination: None,
        direction_initiated: Some(ToDevice),
    })];
    for direction in Direction::ALL {
        let flow = flow4(direction, tcp(50_001));
        assert_eq!(check(&server, &flow.with_initiator(ToDevice), &NO), permitted(0));
        assert_eq!(check(&server, &flow.with_initiator(FromDevice), &NO), NOT_LISTED);
        assert_eq!(check(&server, &flow, &NO), open(Reason::Initiator, 0));
    }
}

#[test]
fn unmatched_initiator_does_not_stop_later_entries() {
    let aces = [
        Ace::new("outgoing", Action::Accept).with_l4(L4Match::Tcp {
            source: None,
            destination: None,
            direction_initiated: Some(FromDevice),
        }),
        Ace::new("any-tcp", Action::Accept).with_l4(L4Match::Tcp {
            source: None,
            destination: None,
            direction_initiated: None,
        }),
    ];
    let flow = flow4(ToDevice, tcp(443));
    assert_eq!(check(&aces, &flow.with_initiator(ToDevice), &NO), permitted(1));
    // Unknown initiator, but both possibilities are permitted.
    assert_eq!(check(&aces, &flow, &NO), permitted(1));
}

#[test]
fn unknown_direction_is_always_undetermined() {
    let everything = [Ace::new("all", Action::Accept)];
    let flow = Flow::new(ip(THING4), ip(PEER4), tcp(443)).unwrap();
    assert_eq!(
        check(&everything, &flow, &YES),
        Outcome::Undetermined {
            reason: Reason::Direction,
            entry: None
        }
    );
}

#[test]
fn every_abstraction() {
    let mud = MudMatch::new();
    for (criteria, class) in [
        (
            mud.with_manufacturer("other.example.com"),
            Class::Manufacturer("other.example.com"),
        ),
        (
            mud.with_same_manufacturer(),
            Class::SameManufacturer {
                authority: "lighting.example.com",
            },
        ),
        (
            mud.with_model("https://other.example.com/hub"),
            Class::Model("https://other.example.com/hub"),
        ),
        (mud.with_local_networks(), Class::LocalNetworks),
        (
            mud.with_controller("https://lighting.example.com/hubs"),
            Class::Controller("https://lighting.example.com/hubs"),
        ),
        (
            mud.with_my_controller(),
            Class::MyController { mud_url: URL },
        ),
    ] {
        for direction in Direction::ALL {
            let flow = flow4(direction, tcp(443));
            let accept = [Ace::new("e", Action::Accept).with_mud(criteria)];
            assert_eq!(check(&accept, &flow, &YES), permitted(0), "{class}");
            assert_eq!(check(&accept, &flow, &NO), NOT_LISTED, "{class}");
            assert_eq!(
                check(&accept, &flow, &UNKNOWN),
                open(Reason::Unresolved(class), 0)
            );

            // An unresolved drop entry in front of a general accept must not vanish either.
            let drop = [
                Ace::new("d", Action::Drop).with_mud(criteria),
                Ace::new("all", Action::Accept),
            ];
            assert_eq!(check(&drop, &flow, &YES), dropped(0), "{class}");
            assert_eq!(check(&drop, &flow, &NO), permitted(1), "{class}");
            assert_eq!(
                check(&drop, &flow, &UNKNOWN),
                open(Reason::Unresolved(class), 0)
            );
        }
    }
}

#[test]
fn dns_names_are_resolved_for_the_remote_side() {
    let from = [Ace::new("e", Action::Accept)
        .with_ip(IpMatch::new(IpFamily::V4).with_destination_dns("a.example.com"))];
    let to = [Ace::new("e", Action::Accept)
        .with_ip(IpMatch::new(IpFamily::V4).with_source_dns("a.example.com"))];
    for (aces, direction, wrong_direction) in
        [(&from, FromDevice, ToDevice), (&to, ToDevice, FromDevice)]
    {
        let flow = flow4(direction, tcp(443));
        assert_eq!(check(aces, &flow, &YES), permitted(0));
        assert_eq!(check(aces, &flow, &NO), NOT_LISTED);
        assert_eq!(
            check(aces, &flow, &UNKNOWN),
            open(Reason::Unresolved(Class::DnsName("a.example.com")), 0)
        );
        // RFC 8520 section 8.2: a name for the Thing's side must not be used.
        assert_eq!(
            check(aces, &flow4(wrong_direction, tcp(443)), &YES),
            open(Reason::UnusableMatch(Defect::ThingSideDnsName), 0)
        );
    }
}

#[test]
fn combined_criteria_are_anded() {
    /// Only the local network is a match.
    struct OnlyLocal;
    impl Resolver for OnlyLocal {
        fn lookup(&self, class: Class<'_>, _: IpAddr) -> Membership {
            match class {
                Class::LocalNetworks => Membership::Member,
                Class::MyController { .. } => Membership::Unknown,
                _ => Membership::NotMember,
            }
        }
    }
    let flow = flow4(FromDevice, tcp(443));
    let both = |mud| [Ace::new("e", Action::Accept).with_mud(mud)];
    let local = MudMatch::new().with_local_networks();
    assert_eq!(check(&both(local), &flow, &OnlyLocal), permitted(0));
    assert_eq!(
        check(&both(local.with_controller("urn:x")), &flow, &OnlyLocal),
        NOT_LISTED
    );
    // A definite "no" wins over an unresolved class.
    assert_eq!(
        check(
            &both(local.with_my_controller().with_same_manufacturer()),
            &flow,
            &OnlyLocal
        ),
        NOT_LISTED
    );
    let unresolved = both(local.with_my_controller());
    assert_eq!(
        check(&unresolved, &flow, &OnlyLocal),
        open(Reason::Unresolved(Class::MyController { mud_url: URL }), 0)
    );
}

#[test]
fn networks_follow_the_direction() {
    let v4 = IpMatch::new(IpFamily::V4);
    let peer = net("198.51.100.0/24");
    let thing = net("192.0.2.10/32");
    for (criteria, direction, expected) in [
        (v4.with_destination(peer), FromDevice, permitted(0)),
        (v4.with_source(peer), FromDevice, NOT_LISTED),
        (v4.with_source(peer), ToDevice, permitted(0)),
        (v4.with_destination(peer), ToDevice, NOT_LISTED),
        (v4.with_source(thing).with_destination(peer), FromDevice, permitted(0)),
        (v4.with_source(peer).with_destination(peer), FromDevice, NOT_LISTED),
    ] {
        let aces = [Ace::new("e", Action::Accept).with_ip(criteria)];
        let result = check(&aces, &flow4(direction, tcp(443)), &NO);
        assert_eq!(result, expected, "{criteria:?} {direction:?}");
    }

    let v6 = [Ace::new("e", Action::Accept)
        .with_ip(IpMatch::new(IpFamily::V6).with_destination(net("2001:db8:2::/48")))];
    assert_eq!(check(&v6, &flow6(FromDevice, tcp(443)), &NO), permitted(0));
    assert_eq!(check(&v6, &flow4(FromDevice, tcp(443)), &NO), NOT_LISTED);
}

#[test]
fn ports_follow_the_direction() {
    for (source, destination, direction, expected) in [
        (None, HTTPS, FromDevice, permitted(0)),
        (HTTPS, None, FromDevice, NOT_LISTED),
        (HTTPS, None, ToDevice, permitted(0)),
        (None, HTTPS, ToDevice, NOT_LISTED),
        (Some(PortMatch::Gte(50_000)), HTTPS, FromDevice, permitted(0)),
        (Some(PortMatch::Gte(50_001)), HTTPS, FromDevice, NOT_LISTED),
        (Some(PortMatch::Neq(50_000)), HTTPS, FromDevice, NOT_LISTED),
    ] {
        for (l4, transport, other) in [
            (
                L4Match::Tcp {
                    source,
                    destination,
                    direction_initiated: None,
                },
                tcp(443),
                udp(443),
            ),
            (
                L4Match::Udp {
                    source,
                    destination,
                },
                udp(443),
                tcp(443),
            ),
        ] {
            let aces = [Ace::new("e", Action::Accept).with_l4(l4)];
            assert_eq!(check(&aces, &flow4(direction, transport), &NO), expected);
            assert_eq!(check(&aces, &flow4(direction, other), &NO), NOT_LISTED);
        }
    }
}

#[test]
fn hidden_ports_and_protocol() {
    let https = [Ace::new("e", Action::Accept).with_l4(L4Match::Tcp {
        source: None,
        destination: HTTPS,
        direction_initiated: None,
    })];
    let any_tcp = [Ace::new("e", Action::Accept).with_l4(L4Match::Tcp {
        source: None,
        destination: Some(PortMatch::Gte(0)),
        direction_initiated: None,
    })];
    let fragment = flow4(FromDevice, Transport::Protocol(6));
    assert_eq!(check(&https, &fragment, &NO), open(Reason::Ports, 0));
    assert_eq!(check(&any_tcp, &fragment, &NO), permitted(0));

    let opaque = flow4(FromDevice, Transport::Unknown);
    assert_eq!(check(&https, &opaque, &NO), open(Reason::Protocol, 0));
    assert_eq!(check(&any_tcp, &opaque, &NO), open(Reason::Protocol, 0));

    // A protocol without ports cannot match either.
    let gre = flow4(FromDevice, Transport::Protocol(47));
    assert_eq!(check(&https, &gre, &NO), NOT_LISTED);
}

#[test]
fn protocol_number_alone() {
    let gre = [Ace::new("e", Action::Accept)
        .with_ip(IpMatch::new(IpFamily::V4).with_protocol(47))];
    let tcp_only = [Ace::new("e", Action::Accept)
        .with_ip(IpMatch::new(IpFamily::V4).with_protocol(6))];
    assert_eq!(
        check(&gre, &flow4(FromDevice, Transport::Protocol(47)), &NO),
        permitted(0)
    );
    assert_eq!(check(&gre, &flow4(FromDevice, tcp(443)), &NO), NOT_LISTED);
    assert_eq!(check(&tcp_only, &flow4(FromDevice, tcp(443)), &NO), permitted(0));
}

#[test]
fn icmp_types() {
    let echo = [Ace::new("e", Action::Accept).with_l4(L4Match::Icmp {
        icmp_type: Some(8),
        code: Some(0),
    })];
    let any = [Ace::new("e", Action::Accept).with_l4(L4Match::Icmp {
        icmp_type: None,
        code: None,
    })];
    let icmp = |icmp_type, code| Transport::Icmp { icmp_type, code };
    assert_eq!(check(&echo, &flow4(FromDevice, icmp(8, 0)), &NO), permitted(0));
    assert_eq!(check(&echo, &flow4(FromDevice, icmp(8, 1)), &NO), NOT_LISTED);
    assert_eq!(check(&echo, &flow4(FromDevice, icmp(0, 0)), &NO), NOT_LISTED);

    let hidden = flow4(FromDevice, Transport::Protocol(1));
    assert_eq!(check(&echo, &hidden, &NO), open(Reason::IcmpType, 0));
    assert_eq!(check(&any, &hidden, &NO), permitted(0));

    // ICMPv6 is protocol 58; protocol 1 in an IPv6 packet is not ICMP for IPv6.
    assert_eq!(check(&any, &flow6(FromDevice, icmp(128, 0)), &NO), permitted(0));
    assert_eq!(
        check(&any, &flow6(FromDevice, Transport::Protocol(58)), &NO),
        permitted(0)
    );
    assert_eq!(
        check(&any, &flow6(FromDevice, Transport::Protocol(1)), &NO),
        NOT_LISTED
    );
}

#[test]
fn first_match_decides() {
    let aces = [
        Ace::new("no-telnet", Action::Drop).with_l4(L4Match::Tcp {
            source: None,
            destination: Some(PortMatch::Eq(23)),
            direction_initiated: None,
        }),
        Ace::new("all", Action::Accept),
        Ace::new("too-late", Action::Drop),
    ];
    assert_eq!(check(&aces, &flow4(FromDevice, tcp(23)), &NO), dropped(0));
    assert_eq!(check(&aces, &flow4(FromDevice, tcp(24)), &NO), permitted(1));

    let reject = [Ace::new("r", Action::Reject), Ace::new("all", Action::Accept)];
    assert_eq!(check(&reject, &flow4(FromDevice, tcp(23)), &NO), dropped(0));
}

#[test]
fn unknowns_that_cannot_matter_are_ignored() {
    let flow = flow4(FromDevice, tcp(443));
    let local = MudMatch::new().with_local_networks();
    // Unresolved accept, then a definite accept.
    let accept = [
        Ace::new("local", Action::Accept).with_mud(local),
        Ace::new("all", Action::Accept),
    ];
    assert_eq!(check(&accept, &flow, &UNKNOWN), permitted(1));
    // Unresolved drop, then nothing: denied either way.
    let drop = [Ace::new("local", Action::Drop).with_mud(local)];
    assert_eq!(check(&drop, &flow, &UNKNOWN), NOT_LISTED);
    // Unresolved entry after the deciding one.
    let late = [
        Ace::new("all", Action::Accept),
        Ace::new("local", Action::Drop).with_mud(local),
    ];
    assert_eq!(check(&late, &flow, &UNKNOWN), permitted(0));
}

#[test]
fn the_entry_that_matters_is_named() {
    let flow = flow4(FromDevice, tcp(443));
    let aces = [
        Ace::new("a", Action::Accept).with_mud(MudMatch::new().with_controller("urn:a")),
        Ace::new("b", Action::Drop).with_mud(MudMatch::new().with_controller("urn:b")),
        Ace::new("all", Action::Accept),
    ];
    // Only the drop entry can turn the final accept around.
    assert_eq!(
        check(&aces, &flow, &UNKNOWN),
        open(Reason::Unresolved(Class::Controller("urn:b")), 1)
    );
}

/// Knows nothing but the DNS and NTP controllers.
struct Services {
    dns: Membership,
    ntp: Membership,
}

impl Resolver for Services {
    fn lookup(&self, class: Class<'_>, _: IpAddr) -> Membership {
        match class {
            Class::Controller(DNS_CONTROLLER) => self.dns,
            Class::Controller(NTP_CONTROLLER) => self.ntp,
            _ => Membership::Unknown,
        }
    }
}

#[test]
fn dns_and_ntp_defaults() {
    let local = Services {
        dns: Membership::Member,
        ntp: Membership::Member,
    };
    let elsewhere = Services {
        dns: Membership::NotMember,
        ntp: Membership::NotMember,
    };
    let unknown = Services {
        dns: Membership::Unknown,
        ntp: Membership::Unknown,
    };
    for direction in Direction::ALL {
        for (port, basis, urn) in [
            (53, Basis::DefaultDns, DNS_CONTROLLER),
            (123, Basis::DefaultNtp, NTP_CONTROLLER),
        ] {
            for flow in [flow4(direction, udp(port)), flow6(direction, udp(port))] {
                assert_eq!(check(&[], &flow, &local), Outcome::PermittedByFile(basis));
                assert_eq!(check(&[], &flow, &elsewhere), NOT_LISTED);
                let file = MudFile::new(1, URL, "2026-01-01T00:00:00Z", true);
                assert_eq!(
                    outcome(&file, &flow, &unknown),
                    Outcome::Undetermined {
                        reason: Reason::Unresolved(Class::Controller(urn)),
                        entry: None
                    }
                );
            }
            // Appendix A lists UDP only.
            assert_eq!(check(&[], &flow4(direction, tcp(port)), &local), NOT_LISTED);
            // The Thing's own port 53 or 123 does not make it a client of the service.
            let served = Transport::Udp {
                thing_port: port,
                remote_port: 50_000,
            };
            assert_eq!(check(&[], &flow4(direction, served), &local), NOT_LISTED);
        }
    }
}

#[test]
fn a_drop_entry_overrides_the_default() {
    let local = Services {
        dns: Membership::Member,
        ntp: Membership::Member,
    };
    let no_dns = [Ace::new("no-dns", Action::Drop)
        .with_mud(MudMatch::new().with_controller(DNS_CONTROLLER))
        .with_l4(L4Match::Udp {
            source: None,
            destination: Some(PortMatch::Eq(53)),
        })];
    assert_eq!(check(&no_dns, &flow4(FromDevice, udp(53)), &local), dropped(0));
    assert_eq!(
        check(&no_dns, &flow4(FromDevice, udp(123)), &local),
        Outcome::PermittedByFile(Basis::DefaultNtp)
    );
}

#[test]
fn hidden_ports_may_hide_dns() {
    let local = Services {
        dns: Membership::Member,
        ntp: Membership::NotMember,
    };
    let fragment = flow4(FromDevice, Transport::Protocol(17));
    assert_eq!(
        check(&[], &fragment, &local),
        Outcome::Undetermined {
            reason: Reason::Ports,
            entry: None
        }
    );
    assert_eq!(check(&[], &fragment, &NO), NOT_LISTED);
}

#[test]
fn typed_lists_apply_to_their_family_only() {
    let all = [Ace::new("all", Action::Accept)];
    let acls = [Acl::new("l", Some(AclType::Ipv4), &all)];
    let file = BULB.with_from_device_policy(&["l"]).with_acls(&acls);
    assert_eq!(outcome(&file, &flow4(FromDevice, tcp(1)), &NO), permitted(0));
    assert_eq!(outcome(&file, &flow6(FromDevice, tcp(1)), &NO), NOT_LISTED);
}

#[test]
fn unusable_entries_are_undetermined() {
    let v4 = IpMatch::new(IpFamily::V4);
    let udp_any = L4Match::Udp {
        source: None,
        destination: None,
    };
    let inverted = L4Match::Tcp {
        source: None,
        destination: Some(PortMatch::Range {
            lower: 444,
            upper: 443,
        }),
        direction_initiated: None,
    };
    let base = Ace::new("e", Action::Drop);
    for (ace, defect) in [
        (base.with_ip(v4.with_source(net("2001:db8::/32"))), Defect::FamilyConflict),
        (base.with_ip(v4.with_protocol(6)).with_l4(udp_any), Defect::ProtocolConflict),
        (base.with_l4(inverted), Defect::InvertedPortRange),
        (base.with_mud(MudMatch::new().with_controller("")), Defect::EmptyName),
        (base.with_ip(v4.with_destination_dns("")), Defect::EmptyName),
    ] {
        let aces = [ace, Ace::new("all", Action::Accept)];
        assert_eq!(
            check(&aces, &flow4(FromDevice, tcp(443)), &YES),
            open(Reason::UnusableMatch(defect), 0)
        );
    }
    // Other criteria can still rule the entry out.
    let aces = [base.with_l4(inverted), Ace::new("all", Action::Accept)];
    assert_eq!(check(&aces, &flow4(FromDevice, udp(443)), &YES), permitted(1));
}

#[test]
fn unsupported_nodes_are_undetermined() {
    let flow = flow4(FromDevice, tcp(443));
    let dscp = [Ace::new("e", Action::Accept).with_unsupported_match("dscp")];
    assert_eq!(check(&dscp, &flow, &NO), open(Reason::UnsupportedMatch("dscp"), 0));

    let action = [
        Ace::new("e", Action::Other("example:mirror")),
        Ace::new("all", Action::Accept),
    ];
    assert_eq!(
        check(&action, &flow, &NO),
        open(Reason::UnsupportedAction("example:mirror"), 0)
    );

    let all = [Ace::new("all", Action::Accept)];
    let acls = [Acl::new("l", Some(AclType::Other("eth-acl-type")), &all)];
    let file = BULB.with_from_device_policy(&["l"]).with_acls(&acls);
    assert_eq!(
        outcome(&file, &flow, &NO),
        open(Reason::UnsupportedAclType("eth-acl-type"), 0)
    );
}

#[test]
fn missing_and_ambiguous_lists() {
    let all = [Ace::new("all", Action::Accept)];
    let acls = [
        Acl::new("good", None, &all),
        Acl::new("twin", None, &all),
        Acl::new("twin", None, &[]),
    ];
    let file = BULB.with_acls(&acls);
    let flow = flow4(FromDevice, tcp(443));
    let missing = |reason| Outcome::Undetermined {
        reason,
        entry: None,
    };
    assert_eq!(
        outcome(&file.with_from_device_policy(&["gone"]), &flow, &NO),
        missing(Reason::MissingAcl("gone"))
    );
    assert_eq!(
        outcome(&file.with_from_device_policy(&["gone", "good"]), &flow, &NO),
        missing(Reason::MissingAcl("gone"))
    );
    assert_eq!(
        outcome(&file.with_from_device_policy(&["twin"]), &flow, &NO),
        missing(Reason::AmbiguousAcl("twin"))
    );
    // Decided before the missing list is reached.
    assert_eq!(
        outcome(&file.with_from_device_policy(&["good", "gone"]), &flow, &NO),
        permitted(0)
    );
}

#[test]
fn unsupported_version_and_limits() {
    let flow = flow6(FromDevice, tcp(443)).with_initiator(FromDevice);
    let next = MudFile::new(2, URL, "2026-01-01T00:00:00Z", true);
    assert_eq!(
        outcome(&next, &flow, &YES),
        Outcome::Undetermined {
            reason: Reason::UnsupportedVersion(2),
            entry: None
        }
    );

    let aces = [Ace::new("all", Action::Accept); MAX_ACES + 1];
    for (count, expected) in [
        (MAX_ACES, permitted(0)),
        (
            MAX_ACES + 1,
            Outcome::Undetermined {
                reason: Reason::LimitExceeded(Limit::Aces),
                entry: None,
            },
        ),
    ] {
        let acls = [Acl::new("l", None, &aces[..count])];
        let file = BULB.with_from_device_policy(&["l"]).with_acls(&acls);
        assert_eq!(outcome(&file, &flow, &YES), expected);
    }
}

#[test]
fn same_manufacturer_needs_a_usable_mud_url() {
    let aces = [Ace::new("e", Action::Accept)
        .with_mud(MudMatch::new().with_same_manufacturer())];
    let acls = [Acl::new("l", None, &aces)];
    let file = MudFile::new(1, "http://lighting.example.com/a", "2026-01-01T00:00:00Z", true)
        .with_from_device_policy(&["l"])
        .with_acls(&acls);
    assert_eq!(
        outcome(&file, &flow4(FromDevice, tcp(443)), &YES),
        open(Reason::MudUrlAuthority, 0)
    );
}

#[test]
fn the_signature_caveat_is_part_of_the_result() {
    let flow = flow6(FromDevice, tcp(443)).with_initiator(FromDevice);
    let unverified = BULB.evaluate(&flow, &YES, SignatureStatus::default());
    assert_eq!(unverified.signature(), SignatureStatus::NotVerified);
    assert!(unverified.caveat().is_some());
    assert!(unverified.to_string().contains("signature not verified"));

    let verified = BULB.evaluate(&flow, &YES, SignatureStatus::VerifiedByCaller);
    assert_eq!(verified.outcome(), unverified.outcome());
    assert_eq!(verified.caveat(), None);
    assert!(!verified.to_string().contains("signature"));
}
