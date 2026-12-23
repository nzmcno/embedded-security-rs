//! Sample packets, and whether a rule matches them.
//!
//! A packet is concrete except for its remote address: one [`Packet`] stands for a
//! whole set of remote addresses, one bit each. This way one walk through the rules
//! answers for all of them.

use crate::condition::{meets, Limit};
use crate::finding::Chain;
use crate::net::{destination_kind, kind, Family, Interface, Net, Pattern};
use crate::rule::{flag, state, Rule, Target, ICMPV6, TCP, UDP};
use crate::settings::{ManagedPort, Transport};

/// The source port of new connections. Senders usually take a high one.
pub(crate) const SOURCE_PORT: u16 = 50_000;

/// Ports that stand for "all ports". Every range of more than 16,406 ports contains
/// at least one of them.
pub(crate) const SAMPLE_PORTS: [u16; 4] = [4, 16_411, 32_818, 49_225];

/// One public address in every block of 2^27 addresses from 0.0.0.0 to
/// 223.255.255.255. Every prefix of up to 5 bits there contains at least one.
static REMOTE_V4: [u128; 28] = remote_v4();

const fn remote_v4() -> [u128; 28] {
    let mut addresses = [0; 28];
    let mut index = 0;
    while index < addresses.len() {
        // 5.137.201.83, 13.137.201.83, ..., 221.137.201.83
        addresses[index] = ((8 * index as u128 + 5) << 24) | 0x0089_C953;
        index += 1;
    }
    addresses
}

/// First 32 bits of an address in several blocks that IANA has allocated from
/// 2000::/3.
const REMOTE_V6_BLOCKS: [u32; 16] = [
    0x2001_12C9, 0x2001_4B37, 0x2003_0051, 0x2405_8A13, 0x240E_31C7, 0x2411_5B09, 0x2603_7C21,
    0x2607_D3A5, 0x2620_0117, 0x2631_4E6B, 0x2803_96F1, 0x2806_2AD3, 0x2A01_C5E7, 0x2A0D_13B9,
    0x2A12_E84F, 0x2C0F_7A35,
];

static REMOTE_V6: [u128; 16] = remote_v6();

const fn remote_v6() -> [u128; 16] {
    let mut addresses = [0; 16];
    let mut index = 0;
    while index < addresses.len() {
        let block = REMOTE_V6_BLOCKS[index] as u128;
        addresses[index] = (block << 96) | 0x39B1_0000_5C3E_81A7_204D_96F3;
        index += 1;
    }
    addresses
}

/// A link-local neighbour.
static NEIGHBOR: [u128; 1] = [0xFE80_0000_0000_0000_5C3E_81A7_204D_96F3];

/// What the packet is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    /// The first packet of a connection to this port.
    Port(ManagedPort),
    /// A later packet of a TCP connection.
    Established,
    /// ICMPv6 neighbour solicitation (135) or advertisement (136).
    Neighbor(u8),
    /// ICMPv6 `Packet Too Big` for an existing connection.
    PacketTooBig,
}

#[derive(Clone, Copy)]
pub(crate) struct Packet<'a> {
    chain: Chain,
    family: Family,
    remote: &'static [u128],
    /// Destination of packets to and through the gateway. `None` for an address
    /// that no rule names.
    pub(crate) destination: Option<u128>,
    /// Conditions on the address of this side can be judged.
    knows_local: bool,
    pub(crate) input: Option<Interface<'a>>,
    pub(crate) output: Option<Interface<'a>>,
    protocol: u8,
    destination_port: u16,
    flags: u8,
    icmp_type: u8,
    state: u8,
    hop_limit: Option<u8>,
}

/// Remote addresses for which a rule matches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Match {
    /// The rule matches for certain.
    pub(crate) certain: u32,
    /// The rule may match. Contains `certain`.
    pub(crate) possible: u32,
}

impl Match {
    const NONE: Self = Self {
        certain: 0,
        possible: 0,
    };
}

impl Packet<'_> {
    pub(crate) fn new(chain: Chain, family: Family, service: Service) -> Self {
        let mut packet = Self {
            chain,
            family,
            remote: public_addresses(family),
            destination: None,
            // The own address of the gateway, as a source, is not known.
            knows_local: chain != Chain::Output,
            input: None,
            output: None,
            protocol: ICMPV6,
            destination_port: 0,
            flags: 0,
            icmp_type: 0,
            state: state::NEW,
            hop_limit: None,
        };
        match service {
            Service::Port(port) => {
                packet.protocol = number(port.transport);
                packet.destination_port = port.port;
                packet.flags = flag::SYN;
            }
            Service::Established => {
                packet.protocol = TCP;
                packet.destination_port = SOURCE_PORT;
                packet.flags = flag::ACK;
                packet.state = state::ESTABLISHED;
            }
            Service::Neighbor(icmp_type) => {
                packet.remote = &NEIGHBOR;
                // Sent to a multicast address or to the address of the gateway.
                packet.knows_local = false;
                packet.icmp_type = icmp_type;
                // Not tracked by the kernel, see the specification.
                packet.state = state::UNTRACKED;
                // RFC 4861, sections 7.1.1 and 7.1.2: anything else is discarded.
                packet.hop_limit = Some(255);
            }
            Service::PacketTooBig => {
                packet.icmp_type = 2;
                packet.state = state::RELATED;
            }
        }
        packet
    }

    /// All remote addresses.
    pub(crate) fn everyone(&self) -> u32 {
        let count = u32::try_from(self.remote.len()).unwrap_or(32);
        u32::MAX.checked_shr(32u32.saturating_sub(count)).unwrap_or(0)
    }

    /// For which remote addresses the rule matches.
    pub(crate) fn matches(&self, rule: &Rule<'_>) -> Match {
        // The samples have no routing header and are no later fragments. But a sender
        // can add the header, so a rule that accepts it may let the packet in.
        let needs_header = rule.routing_header;
        if (needs_header && rule.target != Target::Accept) || rule.fragment == Some(true) {
            return Match::NONE;
        }
        let has_ports = self.protocol == TCP || self.protocol == UDP;
        let needs_ports = rule.source_ports.is_some() || rule.destination_ports.is_some();
        let matches = meets(&rule.protocol, |protocol| *protocol == self.protocol)
            && (has_ports || !needs_ports)
            && (self.protocol == TCP || rule.flags.is_none())
            && (self.protocol == ICMPV6 || rule.icmp.is_none())
            && meets(&rule.source_ports, |ports| ports.contains(SOURCE_PORT))
            && meets(&rule.destination_ports, |ports| {
                ports.contains(self.destination_port)
            })
            && meets(&rule.flags, |flags| self.flags & flags.mask == flags.set)
            && meets(&rule.icmp, |icmp| {
                icmp.kind == self.icmp_type && icmp.code.unwrap_or(0) == 0
            });
        if !matches {
            return Match::NONE;
        }
        // In INPUT and FORWARD the source is remote, in OUTPUT the destination.
        let (remote, local) = match self.chain {
            Chain::Input | Chain::Forward => (&rule.source, &rule.destination),
            Chain::Output => (&rule.destination, &rule.source),
        };
        let parts = [
            self.interface(&rule.input, self.input),
            self.interface(&rule.output, self.output),
            self.state(rule),
            self.kind(rule),
            match self.hop_limit {
                _ if rule.hop_limit.is_none() => Some(true),
                Some(limit) => Some(meets(&rule.hop_limit, |value| *value == limit)),
                None => None,
            },
            if self.knows_local || local.is_none() {
                Some(meets(local, |net| {
                    self.destination.is_some_and(|address| net.contains(address))
                }))
            } else {
                None
            },
            if rule.unclear || needs_header { None } else { Some(true) },
        ];
        if parts.contains(&Some(false)) {
            return Match::NONE;
        }
        let possible = matching(self.remote, remote);
        Match {
            certain: if parts.contains(&None) { 0 } else { possible },
            possible,
        }
    }

    /// `None` if the answer is not known, for example for `-i` in OUTPUT.
    fn interface(
        &self,
        limit: &Limit<Pattern<'_>>,
        interface: Option<Interface<'_>>,
    ) -> Option<bool> {
        if limit.is_none() {
            return Some(true);
        }
        let interface = interface?;
        Some(meets(limit, |pattern| pattern.matches(&interface)))
    }

    fn state(&self, rule: &Rule<'_>) -> Option<bool> {
        let Some(limit) = &rule.states else {
            return Some(true);
        };
        if limit.value & self.state != 0 {
            Some(!limit.negated)
        } else if limit.value & !state::REAL != 0 {
            // Whether an address was translated is not known.
            None
        } else {
            Some(limit.negated)
        }
    }

    /// `-m addrtype --dst-type`
    fn kind(&self, rule: &Rule<'_>) -> Option<bool> {
        let Some(limit) = &rule.destination_kinds else {
            return Some(true);
        };
        if self.chain != Chain::Input || !self.knows_local {
            return None;
        }
        let own = self.destination.map_or(kind::LOCAL, |address| {
            destination_kind(address, self.family)
        });
        if limit.value & own != 0 {
            Some(!limit.negated)
        } else if limit.value & kind::OTHER != 0 {
            None
        } else {
            Some(limit.negated)
        }
    }
}

/// The addresses that meet the limit, one bit each.
fn matching(addresses: &[u128], limit: &Limit<Net>) -> u32 {
    let mut bit = 1u32;
    let mut found = 0;
    for address in addresses {
        if meets(limit, |net| net.contains(*address)) {
            found |= bit;
        }
        bit = bit.wrapping_shl(1);
    }
    found
}

/// `true` if some of the public sample addresses meet the limit.
pub(crate) fn admits_public(limit: &Limit<Net>, family: Family) -> bool {
    matching(public_addresses(family), limit) != 0
}

fn public_addresses(family: Family) -> &'static [u128] {
    match family {
        Family::V4 => &REMOTE_V4,
        Family::V6 => &REMOTE_V6,
    }
}

/// Protocol number.
pub(crate) const fn number(transport: Transport) -> u8 {
    match transport {
        Transport::Tcp => TCP,
        Transport::Udp => UDP,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::Counter;
    use crate::text::Words;

    const ALL_V4: u32 = (1 << 28) - 1;

    fn rule(text: &str, family: Family) -> Rule<'_> {
        let mut rule = Rule::new(1, 0, Counter::Absent);
        rule.read(&mut Words::new(text.as_bytes()), family, |_| None);
        rule
    }

    fn ssh(rule_text: &str) -> Match {
        let service = Service::Port(ManagedPort::tcp(22));
        let mut packet = Packet::new(Chain::Input, Family::V4, service);
        packet.input = Some(Interface::Named(b"eth0"));
        packet.matches(&rule(rule_text, Family::V4))
    }

    fn certain(mask: u32) -> Match {
        Match {
            certain: mask,
            possible: mask,
        }
    }

    #[test]
    fn sample_addresses() {
        let inside = |text: &str, address| {
            Net::parse(text.as_bytes(), Family::V4).unwrap().contains(address)
        };
        for address in REMOTE_V4 {
            for block in [
                "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
                "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
            ] {
                assert!(!inside(block, address));
            }
        }
        let global = Net::parse(b"2000::/3", Family::V6).unwrap();
        assert!(REMOTE_V6.iter().all(|address| global.contains(*address)));
        let link_local = Net::parse(b"fe80::/10", Family::V6).unwrap();
        assert!(link_local.contains(NEIGHBOR[0]));
    }

    #[test]
    fn everyone_has_one_bit_for_each_address() {
        let port = Service::Port(ManagedPort::tcp(22));
        let packet = |family, service| Packet::new(Chain::Input, family, service).everyone();
        assert_eq!(packet(Family::V4, port), ALL_V4);
        assert_eq!(packet(Family::V6, port), 0xFFFF);
        assert_eq!(packet(Family::V6, Service::Neighbor(135)), 1);
    }

    #[test]
    fn conditions_that_can_be_judged() {
        for text in [
            "", "-p tcp", "! -p udp", "-p tcp --dport 22", "-p tcp --dport 1:1023",
            "-p tcp ! --dport 80", "-p tcp --sport 1024:65535", "-i eth0", "-i eth+", "! -i lo",
            "-m state --state NEW,ESTABLISHED", "-m conntrack ! --ctstate INVALID",
            "-p tcp --syn", "-p tcp --tcp-flags SYN,ACK SYN", "! -f", "! -d 192.0.2.1",
            "-m addrtype --dst-type LOCAL", "! -s 10.0.0.0/8",
        ] {
            assert_eq!(ssh(text), certain(ALL_V4), "{text}");
        }
        for text in [
            "-p udp", "-p tcp --dport 80", "-p tcp --sport 53", "-i br0", "-f", "! -i eth0",
            "-m state --state RELATED,ESTABLISHED", "-p tcp ! --syn", "-d 192.0.2.1",
            "-s 10.0.0.0/8", "-m addrtype --dst-type MULTICAST", "-p icmp --icmp-type 8",
            "-p tcp --tcp-flags ALL NONE", "-m limit --limit 1/s -p udp",
        ] {
            assert_eq!(ssh(text), certain(0), "{text}");
        }
    }

    #[test]
    fn conditions_that_stay_open() {
        let open = Match {
            certain: 0,
            possible: ALL_V4,
        };
        for text in [
            "-m limit --limit 1/s", "-m mark --mark 1", "-m set ! --match-set x src",
            "-m conntrack --ctstate DNAT", "-m addrtype --dst-type UNICAST", "-o eth1",
        ] {
            assert_eq!(ssh(text), open, "{text}");
        }
    }

    #[test]
    fn half_of_the_addresses() {
        // 5, 13, ..., 125 are below 128: 16 of 28.
        assert_eq!(ssh("-s 0.0.0.0/1"), certain(0xFFFF));
        assert_eq!(ssh("! -s 0.0.0.0/1"), certain(ALL_V4 & !0xFFFF));
    }

    #[test]
    fn icmpv6() {
        let of = |service, text: &str| {
            let packet = Packet::new(Chain::Input, Family::V6, service);
            packet.matches(&rule(text, Family::V6)).certain
        };
        let neighbor = Service::Neighbor(135);
        let text = "-p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255";
        assert_eq!(of(neighbor, text), 1);
        assert_eq!(of(neighbor, "-s fe80::/10"), 1);
        assert_eq!(of(neighbor, "-m rt --rt-type 0"), 0);
        assert_eq!(of(neighbor, "-m state --state RELATED,ESTABLISHED"), 0);
        assert_eq!(of(neighbor, "-m state --state INVALID"), 0);
        assert_eq!(of(neighbor, "-p tcp"), 0);
        let header = rule("-m rt --rt-type 2 -j ACCEPT", Family::V6);
        let found = Packet::new(Chain::Input, Family::V6, neighbor).matches(&header);
        assert_eq!((found.certain, found.possible), (0, 1));
        // The destination of a solicitation is not known.
        assert_eq!(of(neighbor, "-d ff02::/16"), 0);
        let too_big = Service::PacketTooBig;
        assert_eq!(of(too_big, "-m state --state RELATED,ESTABLISHED"), 0xFFFF);
        assert_eq!(of(too_big, "-p icmpv6 --icmpv6-type 2/0"), 0xFFFF);
        assert_eq!(of(too_big, "-m hl --hl-eq 255"), 0);
        assert_eq!(of(Service::Established, "-m state --state ESTABLISHED"), 0xFFFF);
    }
}
