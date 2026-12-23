//! Borrowed records for access lists: the parts of `ietf-access-control-list` (RFC 8519)
//! that MUD files use, with the MUD and DNS name extensions of RFC 8520.
//!
//! All constructors are `const fn`, so records can be `const` tables.

use crate::network::{IpFamily, Network};

/// Module prefix that RFC 7951 section 6.8 allows in front of identity names.
const ACL_MODULE: &str = "ietf-access-control-list:";

pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
pub(crate) const ICMP: u8 = 1;
pub(crate) const ICMPV6: u8 = 58;

fn local_name(identity: &str) -> &str {
    identity.strip_prefix(ACL_MODULE).unwrap_or(identity)
}

/// Direction relative to the Thing (`ietf-mud:direction`).
///
/// Used for the direction of a flow and for the side that initiated a TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// `from-device`: sent, or initiated, by the Thing.
    FromDevice,
    /// `to-device`: sent to the Thing, or initiated by its peer.
    ToDevice,
}

impl Direction {
    /// Both directions.
    pub const ALL: [Self; 2] = [Self::FromDevice, Self::ToDevice];

    /// Maps `from-device` and `to-device`; anything else is `None`.
    #[must_use]
    pub fn from_yang(value: &str) -> Option<Self> {
        match value {
            "from-device" => Some(Self::FromDevice),
            "to-device" => Some(Self::ToDevice),
            _ => None,
        }
    }

    /// The YANG name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FromDevice => "from-device",
            Self::ToDevice => "to-device",
        }
    }
}

/// Type of an access list (`acl/type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AclType<'a> {
    /// `ipv4-acl-type`: the list applies to IPv4 only.
    Ipv4,
    /// `ipv6-acl-type`: the list applies to IPv6 only.
    Ipv6,
    /// Any other type. MUD files are limited to the two above (RFC 8520 section 2).
    Other(&'a str),
}

impl<'a> AclType<'a> {
    /// Maps the JSON value, with or without the module prefix.
    #[must_use]
    pub fn from_yang(value: &'a str) -> Self {
        match local_name(value) {
            "ipv4-acl-type" => Self::Ipv4,
            "ipv6-acl-type" => Self::Ipv6,
            _ => Self::Other(value),
        }
    }
}

/// Forwarding action of an entry (`actions/forwarding`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Action<'a> {
    /// `accept`.
    Accept,
    /// `drop`.
    Drop,
    /// `reject`; treated like `drop`, as RFC 8520 section 2 allows.
    Reject,
    /// Any other action. A matching entry makes the outcome undetermined.
    Other(&'a str),
}

impl<'a> Action<'a> {
    /// Maps the JSON value, with or without the module prefix.
    #[must_use]
    pub fn from_yang(value: &'a str) -> Self {
        match local_name(value) {
            "accept" => Self::Accept,
            "drop" => Self::Drop,
            "reject" => Self::Reject,
            _ => Self::Other(value),
        }
    }
}

/// A port criterion: an operator with a port, or a range (RFC 8519 section 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortMatch {
    /// `eq`, also the default if no operator is given.
    Eq(u16),
    /// `neq`.
    Neq(u16),
    /// `lte`: this port and all below.
    Lte(u16),
    /// `gte`: this port and all above.
    Gte(u16),
    /// `lower-port` to `upper-port`, both included. `lower > upper` is invalid; the entry is
    /// then reported as unusable.
    Range {
        /// `lower-port`.
        lower: u16,
        /// `upper-port`.
        upper: u16,
    },
}

impl PortMatch {
    /// Maps an operator name and a port. `None` for an unknown operator: pass that to
    /// [`Ace::with_unsupported_match`].
    #[must_use]
    pub fn from_operator(operator: &str, port: u16) -> Option<Self> {
        match operator {
            "eq" => Some(Self::Eq(port)),
            "neq" => Some(Self::Neq(port)),
            "lte" => Some(Self::Lte(port)),
            "gte" => Some(Self::Gte(port)),
            _ => None,
        }
    }

    /// `true` if `port` satisfies the criterion. An inverted range matches nothing.
    #[must_use]
    pub const fn matches(self, port: u16) -> bool {
        match self {
            Self::Eq(p) => port == p,
            Self::Neq(p) => port != p,
            Self::Lte(p) => port <= p,
            Self::Gte(p) => port >= p,
            Self::Range { lower, upper } => lower <= port && port <= upper,
        }
    }

    /// `true` if every port satisfies the criterion.
    #[must_use]
    pub const fn is_any(self) -> bool {
        matches!(
            self,
            Self::Lte(u16::MAX)
                | Self::Gte(0)
                | Self::Range {
                    lower: 0,
                    upper: u16::MAX
                }
        )
    }

    /// `true` for a range whose lower port exceeds its upper port.
    #[must_use]
    pub const fn is_inverted(self) -> bool {
        match self {
            Self::Range { lower, upper } => lower > upper,
            _ => false,
        }
    }

    /// Number of ports that satisfy the criterion.
    pub(crate) const fn count(self) -> u32 {
        match self {
            Self::Eq(_) => 1,
            Self::Neq(_) => 65_535,
            Self::Lte(p) => p as u32 + 1,
            Self::Gte(p) => 65_536 - p as u32,
            Self::Range { lower, upper } => {
                if lower > upper {
                    0
                } else {
                    upper as u32 - lower as u32 + 1
                }
            }
        }
    }
}

/// Transport criteria: the `tcp`, `udp` or `icmp` container.
///
/// A record without criteria still restricts the entry to that protocol. **An empty container
/// in a file does not say that**: in YANG it is the same as no container (RFC 7950 section
/// 7.5.1). If `{ "tcp": {} }` is not confirmed by `protocol` 6, leave the record out and use
/// [`Ace::with_unsupported_match`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum L4Match {
    /// `tcp`.
    Tcp {
        /// `source-port`.
        source: Option<PortMatch>,
        /// `destination-port`.
        destination: Option<PortMatch>,
        /// `ietf-mud:direction-initiated`: the side that opened the connection
        /// (RFC 8520 section 4.8). It exists for TCP only; if a file has it elsewhere, use
        /// [`Ace::with_unsupported_match`].
        direction_initiated: Option<Direction>,
    },
    /// `udp`.
    Udp {
        /// `source-port`.
        source: Option<PortMatch>,
        /// `destination-port`.
        destination: Option<PortMatch>,
    },
    /// `icmp`: ICMP for IPv4 and ICMPv6 for IPv6.
    Icmp {
        /// `type`.
        icmp_type: Option<u8>,
        /// `code`.
        code: Option<u8>,
    },
}

/// Network-layer criteria: the `ipv4` or `ipv6` container with its DNS name extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct IpMatch<'a> {
    /// Which container it is.
    pub family: IpFamily,
    /// `protocol`.
    pub protocol: Option<u8>,
    /// `source-ipv4-network` or `source-ipv6-network`.
    pub source: Option<Network>,
    /// `destination-ipv4-network` or `destination-ipv6-network`.
    pub destination: Option<Network>,
    /// `ietf-acldns:src-dnsname`.
    pub source_dns: Option<&'a str>,
    /// `ietf-acldns:dst-dnsname`.
    pub destination_dns: Option<&'a str>,
}

/// The address criteria of an [`IpMatch`], sorted by side instead of source and destination.
pub(crate) struct Sides<'a> {
    pub(crate) thing_network: Option<Network>,
    pub(crate) remote_network: Option<Network>,
    pub(crate) thing_dns: Option<&'a str>,
    pub(crate) remote_dns: Option<&'a str>,
}

impl<'a> IpMatch<'a> {
    /// An `ipv4` or `ipv6` container without further criteria. It restricts the entry to that
    /// IP version; see [`L4Match`] about containers that are empty in the file.
    #[must_use]
    pub const fn new(family: IpFamily) -> Self {
        Self {
            family,
            protocol: None,
            source: None,
            destination: None,
            source_dns: None,
            destination_dns: None,
        }
    }

    /// Sets the IP protocol number (for IPv6, of the upper layer).
    #[must_use]
    pub const fn with_protocol(mut self, protocol: u8) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Sets the source network.
    #[must_use]
    pub const fn with_source(mut self, network: Network) -> Self {
        self.source = Some(network);
        self
    }

    /// Sets the destination network.
    #[must_use]
    pub const fn with_destination(mut self, network: Network) -> Self {
        self.destination = Some(network);
        self
    }

    /// Sets the source DNS name.
    #[must_use]
    pub const fn with_source_dns(mut self, name: &'a str) -> Self {
        self.source_dns = Some(name);
        self
    }

    /// Sets the destination DNS name.
    #[must_use]
    pub const fn with_destination_dns(mut self, name: &'a str) -> Self {
        self.destination_dns = Some(name);
        self
    }

    pub(crate) const fn sides(&self, direction: Direction) -> Sides<'a> {
        match direction {
            Direction::FromDevice => Sides {
                thing_network: self.source,
                remote_network: self.destination,
                thing_dns: self.source_dns,
                remote_dns: self.destination_dns,
            },
            Direction::ToDevice => Sides {
                thing_network: self.destination,
                remote_network: self.source,
                thing_dns: self.destination_dns,
                remote_dns: self.source_dns,
            },
        }
    }
}

/// The `ietf-mud:mud` container of a match (RFC 8520 section 4). All criteria describe the
/// peer of the Thing and are ANDed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct MudMatch<'a> {
    /// `manufacturer`: authority of the peer's MUD URL.
    pub manufacturer: Option<&'a str>,
    /// `same-manufacturer`: the peer's MUD URL has the same authority as this one.
    pub same_manufacturer: bool,
    /// `model`: complete MUD URL of the peer.
    pub model: Option<&'a str>,
    /// `local-networks`.
    pub local_networks: bool,
    /// `controller`: name of a class of hosts, a URI or a well-known URN.
    pub controller: Option<&'a str>,
    /// `my-controller`: the controllers of this MUD URL.
    pub my_controller: bool,
}

impl<'a> MudMatch<'a> {
    /// No criteria.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            manufacturer: None,
            same_manufacturer: false,
            model: None,
            local_networks: false,
            controller: None,
            my_controller: false,
        }
    }

    /// Adds `manufacturer`.
    #[must_use]
    pub const fn with_manufacturer(mut self, authority: &'a str) -> Self {
        self.manufacturer = Some(authority);
        self
    }

    /// Adds `same-manufacturer`.
    #[must_use]
    pub const fn with_same_manufacturer(mut self) -> Self {
        self.same_manufacturer = true;
        self
    }

    /// Adds `model`.
    #[must_use]
    pub const fn with_model(mut self, mud_url: &'a str) -> Self {
        self.model = Some(mud_url);
        self
    }

    /// Adds `local-networks`.
    #[must_use]
    pub const fn with_local_networks(mut self) -> Self {
        self.local_networks = true;
        self
    }

    /// Adds `controller`.
    #[must_use]
    pub const fn with_controller(mut self, uri: &'a str) -> Self {
        self.controller = Some(uri);
        self
    }

    /// Adds `my-controller`.
    #[must_use]
    pub const fn with_my_controller(mut self) -> Self {
        self.my_controller = true;
        self
    }

    /// Number of abstractions used.
    pub(crate) fn count(&self) -> usize {
        [
            self.manufacturer.is_some(),
            self.same_manufacturer,
            self.model.is_some(),
            self.local_networks,
            self.controller.is_some(),
            self.my_controller,
        ]
        .into_iter()
        .filter(|used| *used)
        .count()
    }
}

/// What makes a match unusable. Such an entry can neither match nor be ruled out: treating it
/// as "does not match" would silently disable a drop entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Defect {
    /// An `ipv4` container in an IPv6 list or the reverse, or a prefix of the other family.
    FamilyConflict,
    /// `protocol` contradicts the `tcp`, `udp` or `icmp` container.
    ProtocolConflict,
    /// A port range with `lower-port` greater than `upper-port`.
    InvertedPortRange,
    /// A DNS name for the Thing's own side, which RFC 8520 section 8.2 forbids.
    ThingSideDnsName,
    /// An empty class or DNS name.
    EmptyName,
}

impl Defect {
    pub(crate) const fn describe(self) -> &'static str {
        match self {
            Self::FamilyConflict => "ip version contradicts the access list or a prefix",
            Self::ProtocolConflict => "protocol number contradicts the transport container",
            Self::InvertedPortRange => "lower port exceeds upper port",
            Self::ThingSideDnsName => "dns name on the thing's own side",
            Self::EmptyName => "empty class or dns name",
        }
    }
}

/// An access control entry: criteria (`matches`), all of which must hold, and an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Ace<'a> {
    /// `name`.
    pub name: &'a str,
    /// `actions/forwarding`.
    pub action: Action<'a>,
    /// `matches/ietf-mud:mud`.
    pub mud: MudMatch<'a>,
    /// `matches/ipv4` or `matches/ipv6`.
    pub ip: Option<IpMatch<'a>>,
    /// `matches/tcp`, `matches/udp` or `matches/icmp`.
    pub l4: Option<L4Match>,
    /// Name of a match node that these records cannot express.
    pub unsupported_match: Option<&'a str>,
}

impl<'a> Ace<'a> {
    /// An entry without criteria. It matches everything the list applies to (RFC 8519
    /// section 4.1).
    #[must_use]
    pub const fn new(name: &'a str, action: Action<'a>) -> Self {
        Self {
            name,
            action,
            mud: MudMatch::new(),
            ip: None,
            l4: None,
            unsupported_match: None,
        }
    }

    /// Sets the MUD abstractions.
    #[must_use]
    pub const fn with_mud(mut self, mud: MudMatch<'a>) -> Self {
        self.mud = mud;
        self
    }

    /// Sets the network-layer criteria.
    #[must_use]
    pub const fn with_ip(mut self, ip: IpMatch<'a>) -> Self {
        self.ip = Some(ip);
        self
    }

    /// Sets the transport criteria.
    #[must_use]
    pub const fn with_l4(mut self, l4: L4Match) -> Self {
        self.l4 = Some(l4);
        self
    }

    /// Records that the file has a match node, called `name`, that these records cannot
    /// express, for example `dscp`, TCP `flags`, `eth` or an extension such as a TLS profile.
    ///
    /// **Do not drop such a node silently.** The entry would then match more than the
    /// manufacturer wrote. If there are several, one name is enough.
    #[must_use]
    pub const fn with_unsupported_match(mut self, name: &'a str) -> Self {
        self.unsupported_match = Some(name);
        self
    }

    /// `ip` contradicts the family of the list, or one of its own prefixes does.
    pub(crate) fn has_family_conflict(&self, list: Option<IpFamily>) -> bool {
        self.ip.is_some_and(|ip| {
            list.is_some_and(|family| family != ip.family)
                || [ip.source, ip.destination]
                    .into_iter()
                    .flatten()
                    .any(|network| network.family() != ip.family)
        })
    }

    /// `protocol` contradicts the transport container.
    pub(crate) fn has_protocol_conflict(&self) -> bool {
        let (Some(ip), Some(l4)) = (self.ip, self.l4) else {
            return false;
        };
        ip.protocol
            .is_some_and(|protocol| protocol != l4.protocol(ip.family))
    }

    /// Port criteria as (source, destination).
    pub(crate) const fn ports(&self) -> (Option<PortMatch>, Option<PortMatch>) {
        match self.l4 {
            Some(
                L4Match::Tcp {
                    source,
                    destination,
                    ..
                }
                | L4Match::Udp {
                    source,
                    destination,
                },
            ) => (source, destination),
            Some(L4Match::Icmp { .. }) | None => (None, None),
        }
    }
}

impl L4Match {
    /// Protocol number the container stands for.
    pub(crate) const fn protocol(&self, family: IpFamily) -> u8 {
        match (self, family) {
            (Self::Tcp { .. }, _) => TCP,
            (Self::Udp { .. }, _) => UDP,
            (Self::Icmp { .. }, IpFamily::V4) => ICMP,
            (Self::Icmp { .. }, IpFamily::V6) => ICMPV6,
        }
    }
}

/// An access list (`acls/acl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Acl<'a> {
    /// `name`, referenced by the policies.
    pub name: &'a str,
    /// `type`. Optional in RFC 8519; without it, the list applies to both IP versions.
    pub acl_type: Option<AclType<'a>>,
    /// `aces/ace`, in file order.
    pub aces: &'a [Ace<'a>],
}

impl<'a> Acl<'a> {
    /// Creates an access list.
    #[must_use]
    pub const fn new(name: &'a str, acl_type: Option<AclType<'a>>, aces: &'a [Ace<'a>]) -> Self {
        Self {
            name,
            acl_type,
            aces,
        }
    }

    /// The IP version the list is limited to by its type.
    pub(crate) const fn family(&self) -> Option<IpFamily> {
        match self.acl_type {
            Some(AclType::Ipv4) => Some(IpFamily::V4),
            Some(AclType::Ipv6) => Some(IpFamily::V6),
            Some(AclType::Other(_)) | None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_operators_at_their_boundaries() {
        let cases: [(PortMatch, &[u16], &[u16]); 7] = [
            (PortMatch::Eq(443), &[443], &[0, 442, 444, 65535]),
            (PortMatch::Neq(443), &[0, 442, 444, 65535], &[443]),
            (PortMatch::Lte(443), &[0, 442, 443], &[444, 65535]),
            (PortMatch::Gte(443), &[443, 444, 65535], &[0, 442]),
            (
                PortMatch::Range {
                    lower: 442,
                    upper: 443,
                },
                &[442, 443],
                &[0, 441, 444, 65535],
            ),
            (PortMatch::Lte(0), &[0], &[1, 65535]),
            (PortMatch::Gte(65535), &[65535], &[0, 65534]),
        ];
        for (criterion, matching, failing) in cases {
            for port in matching {
                assert!(criterion.matches(*port), "{criterion:?} {port}");
            }
            for port in failing {
                assert!(!criterion.matches(*port), "{criterion:?} {port}");
            }
            assert!(!criterion.is_any() && !criterion.is_inverted(), "{criterion:?}");
        }
    }

    #[test]
    fn unrestricted_and_inverted_ports() {
        let range = |lower, upper| PortMatch::Range { lower, upper };
        for any in [PortMatch::Gte(0), PortMatch::Lte(65535), range(0, 65535)] {
            assert!(any.is_any() && any.matches(0) && any.matches(65535));
        }
        assert!(!range(0, 65534).is_any() && !range(1, 65535).is_any());
        assert!(range(2, 1).is_inverted() && !range(1, 1).is_inverted());
        assert!(!range(2, 1).matches(1) && !range(2, 1).matches(2));
    }

    #[test]
    fn port_counts() {
        for (criterion, count) in [
            (PortMatch::Eq(443), 1),
            (PortMatch::Neq(443), 65_535),
            (PortMatch::Lte(0), 1),
            (PortMatch::Lte(65_535), 65_536),
            (PortMatch::Gte(0), 65_536),
            (PortMatch::Gte(65_535), 1),
            (PortMatch::Range { lower: 0, upper: 65_535 }, 65_536),
            (PortMatch::Range { lower: 5, upper: 5 }, 1),
            (PortMatch::Range { lower: 2, upper: 1 }, 0),
        ] {
            assert_eq!(criterion.count(), count, "{criterion:?}");
        }
    }

    #[test]
    fn yang_names() {
        assert_eq!(AclType::from_yang("ipv4-acl-type"), AclType::Ipv4);
        assert_eq!(
            AclType::from_yang("ietf-access-control-list:ipv6-acl-type"),
            AclType::Ipv6
        );
        assert_eq!(AclType::from_yang("eth-acl-type"), AclType::Other("eth-acl-type"));
        assert_eq!(AclType::from_yang("IPV4-ACL-TYPE"), AclType::Other("IPV4-ACL-TYPE"));

        assert_eq!(Action::from_yang("accept"), Action::Accept);
        assert_eq!(Action::from_yang("ietf-access-control-list:drop"), Action::Drop);
        assert_eq!(Action::from_yang("reject"), Action::Reject);
        assert_eq!(Action::from_yang("example:accept"), Action::Other("example:accept"));

        for direction in Direction::ALL {
            assert_eq!(Direction::from_yang(direction.as_str()), Some(direction));
        }
        assert_eq!(Direction::from_yang("both"), None);

        assert_eq!(PortMatch::from_operator("eq", 1), Some(PortMatch::Eq(1)));
        assert_eq!(PortMatch::from_operator("neq", 1), Some(PortMatch::Neq(1)));
        assert_eq!(PortMatch::from_operator("lte", 1), Some(PortMatch::Lte(1)));
        assert_eq!(PortMatch::from_operator("gte", 1), Some(PortMatch::Gte(1)));
        assert_eq!(PortMatch::from_operator("lt", 1), None);
    }

    #[test]
    fn protocol_conflicts() {
        let udp = L4Match::Udp {
            source: None,
            destination: None,
        };
        let icmp = L4Match::Icmp {
            icmp_type: None,
            code: None,
        };
        let conflict = |family, protocol, l4| {
            Ace::new("e", Action::Accept)
                .with_ip(IpMatch::new(family).with_protocol(protocol))
                .with_l4(l4)
                .has_protocol_conflict()
        };
        assert!(!conflict(IpFamily::V4, 17, udp));
        assert!(conflict(IpFamily::V4, 6, udp));
        assert!(!conflict(IpFamily::V4, 1, icmp));
        assert!(conflict(IpFamily::V4, 58, icmp));
        assert!(!conflict(IpFamily::V6, 58, icmp));
        assert!(conflict(IpFamily::V6, 1, icmp));
        assert!(!Ace::new("e", Action::Accept).with_l4(udp).has_protocol_conflict());
    }

    #[test]
    fn family_conflicts() {
        let v6_net: Network = "2001:db8::/32".parse().unwrap();
        let entry = |ip| Ace::new("e", Action::Accept).with_ip(ip);
        let v4 = IpMatch::new(IpFamily::V4);
        assert!(!entry(v4).has_family_conflict(None));
        assert!(!entry(v4).has_family_conflict(Some(IpFamily::V4)));
        assert!(entry(v4).has_family_conflict(Some(IpFamily::V6)));
        assert!(entry(v4.with_source(v6_net)).has_family_conflict(None));
        assert!(entry(v4.with_destination(v6_net)).has_family_conflict(None));
        assert!(!Ace::new("e", Action::Accept).has_family_conflict(Some(IpFamily::V6)));
    }

    #[test]
    fn abstractions_are_counted() {
        assert_eq!(MudMatch::new().count(), 0);
        assert_eq!(MudMatch::default(), MudMatch::new());
        let all = MudMatch::new()
            .with_manufacturer("a.example.com")
            .with_same_manufacturer()
            .with_model("https://a.example.com/m")
            .with_local_networks()
            .with_controller("https://a.example.com/c")
            .with_my_controller();
        assert_eq!(all.count(), 6);
    }
}
