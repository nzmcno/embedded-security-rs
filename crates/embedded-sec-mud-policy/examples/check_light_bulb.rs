//! Maps the JSON text of a MUD file to records, reports problems in the file and checks some
//! observed flows.
//!
//! The crate has no JSON parser. A real tool would fill the records from its own parser; here
//! the JSON is shown next to the record it becomes. The file is made up.
//!
//! Run in a later validation phase: `cargo run --example check_light_bulb`

use std::net::IpAddr;

use embedded_sec_mud_policy::{
    Ace, Acl, AclType, Action, Class, ClassEntry, ClassTable, Direction, Flow, IpFamily, IpMatch,
    L4Match, MudFile, MudMatch, Network, PortMatch, SignatureStatus, Transport,
};

const URL: &str = "https://lighting.example.com/bulb-a";

// "ietf-access-control-list:acls": { "acl": [ {
//   "name": "bulb-v4fr", "type": "ipv4-acl-type",
//   "aces": { "ace": [
const FROM: &[Ace<'static>] = &[
    // { "name": "cloud",
    //   "matches": {
    //     "ipv4": { "ietf-acldns:dst-dnsname": "cloud.example.com", "protocol": 6 },
    //     "tcp": { "ietf-mud:direction-initiated": "from-device",
    //              "destination-port": { "operator": "eq", "port": 443 } } },
    //   "actions": { "forwarding": "accept" } },
    Ace::new("cloud", Action::Accept)
        .with_ip(
            IpMatch::new(IpFamily::V4)
                .with_destination_dns("cloud.example.com")
                .with_protocol(6),
        )
        .with_l4(L4Match::Tcp {
            source: None,
            destination: Some(PortMatch::Eq(443)),
            direction_initiated: Some(Direction::FromDevice),
        }),
    // { "name": "hub",
    //   "matches": {
    //     "ietf-mud:mud": { "my-controller": [null] },
    //     "udp": { "destination-port": { "lower-port": 5683, "upper-port": 5684 } } },
    //   "actions": { "forwarding": "accept" } },
    Ace::new("hub", Action::Accept)
        .with_mud(MudMatch::new().with_my_controller())
        .with_l4(L4Match::Udp {
            source: None,
            destination: Some(PortMatch::Range {
                lower: 5683,
                upper: 5684,
            }),
        }),
    // { "name": "voice",
    //   "matches": { "ietf-mud:mud": { "local-networks": [null] }, "ipv4": { "dscp": 46 } },
    //   "actions": { "forwarding": "accept" } }
    // `dscp` has no field in the records. It must be named, not dropped.
    Ace::new("voice", Action::Accept)
        .with_mud(MudMatch::new().with_local_networks())
        .with_ip(IpMatch::new(IpFamily::V4))
        .with_unsupported_match("dscp"),
];
const ACLS: &[Acl<'static>] = &[Acl::new("bulb-v4fr", Some(AclType::Ipv4), FROM)];

// "ietf-mud:mud": { "mud-version": 1, "mud-url": "https://lighting.example.com/bulb-a",
//   "last-update": "2026-01-28T11:20:51+01:00", "is-supported": true, "cache-validity": 48,
//   "from-device-policy": { "access-lists": { "access-list": [ { "name": "bulb-v4fr" } ] } } }
const FILE: MudFile<'static> = MudFile::new(1, URL, "2026-01-28T11:20:51+01:00", true)
    .with_cache_validity(48)
    .with_from_device_policy(&["bulb-v4fr"])
    .with_acls(ACLS);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Findings:");
    FILE.analyze(|finding| println!("  {finding}"));

    // What this deployment knows. `my-controller` is left out on purpose.
    let cloud: [Network; 1] = ["198.51.100.0/28".parse()?];
    let lan: [Network; 1] = ["192.0.2.0/24".parse()?];
    let entries = [
        ClassEntry::new(Class::DnsName("cloud.example.com"), &cloud),
        ClassEntry::new(Class::LocalNetworks, &lan),
    ];
    let resolver = ClassTable::new(&entries);

    let thing: IpAddr = "192.0.2.10".parse()?;
    let tcp = |remote_port| Transport::Tcp {
        thing_port: 50_000,
        remote_port,
    };
    let udp = |remote_port| Transport::Udp {
        thing_port: 50_000,
        remote_port,
    };
    println!("Flows from the device:");
    for (what, remote, transport) in [
        ("cloud service", "198.51.100.5", tcp(443)),
        ("telnet to a stranger", "203.0.113.9", tcp(23)),
        ("hub, but nobody configured one", "192.0.2.5", udp(5683)),
        ("neighbour, dscp not evaluated", "192.0.2.6", tcp(80)),
        ("dns, no resolver configured", "203.0.113.53", udp(53)),
    ] {
        let flow = Flow::new(thing, remote.parse()?, transport)?
            .with_direction(Direction::FromDevice)
            .with_initiator(Direction::FromDevice);
        let evaluation = FILE.evaluate(&flow, &resolver, SignatureStatus::NotVerified);
        println!("  {what}: {evaluation}");
    }
    Ok(())
}
