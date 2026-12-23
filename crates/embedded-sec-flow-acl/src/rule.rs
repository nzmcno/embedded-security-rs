//! Policy rules: construction, matching and pairwise relations.

use core::fmt;
use core::net::IpAddr;

use crate::flow::{Direction, Flow, IpProtocol, Transport};
use crate::net::{Ipv4Cidr, Ipv6Cidr, Net};
use crate::ports::PortRange;
use crate::relation::{optional_relation, ProductRelation, Relation};
use crate::Error;

/// Outcome a rule or a default prescribes.
///
/// Deliberately exhaustive (not `#[non_exhaustive]`): callers acting on a
/// verdict should not need a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// The policy permits the flow.
    Allow,
    /// The policy does not permit the flow.
    Deny,
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        })
    }
}

/// Result of testing one rule against one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleMatch {
    /// Every condition holds.
    Match,
    /// At least one condition is known to fail.
    NoMatch,
    /// No condition is known to fail, but the rule names a protocol or ports
    /// that the flow does not show (see [`Transport`]).
    Undetermined,
}

/// Address constraint of a rule. Both sides always have the same IP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Addresses {
    /// Any address of either IP version.
    Any,
    V4 { src: Ipv4Cidr, dst: Ipv4Cidr },
    V6 { src: Ipv6Cidr, dst: Ipv6Cidr },
}

impl Addresses {
    /// Normalises `Any` next to a concrete network to that version's `/0`, so
    /// equal match sets have equal representations.
    fn new(src: Net, dst: Net) -> Result<Self, Error> {
        Ok(match (src, dst) {
            (Net::Any, Net::Any) => Self::Any,
            (Net::V4(src), Net::V4(dst)) => Self::V4 { src, dst },
            (Net::V4(src), Net::Any) => Self::V4 {
                src,
                dst: Ipv4Cidr::ANY,
            },
            (Net::Any, Net::V4(dst)) => Self::V4 {
                src: Ipv4Cidr::ANY,
                dst,
            },
            (Net::V6(src), Net::V6(dst)) => Self::V6 { src, dst },
            (Net::V6(src), Net::Any) => Self::V6 {
                src,
                dst: Ipv6Cidr::ANY,
            },
            (Net::Any, Net::V6(dst)) => Self::V6 {
                src: Ipv6Cidr::ANY,
                dst,
            },
            (Net::V4(_), Net::V6(_)) | (Net::V6(_), Net::V4(_)) => {
                return Err(Error::AddressFamilyMismatch)
            }
        })
    }

    fn contains(&self, flow: &Flow) -> bool {
        match (self, flow.src(), flow.dst()) {
            (Self::Any, _, _) => true,
            (Self::V4 { src, dst }, IpAddr::V4(s), IpAddr::V4(d)) => {
                src.contains(s) && dst.contains(d)
            }
            (Self::V6 { src, dst }, IpAddr::V6(s), IpAddr::V6(d)) => {
                src.contains(s) && dst.contains(d)
            }
            _ => false,
        }
    }

    fn relation(&self, other: &Self) -> Relation {
        let mut product = ProductRelation::new();
        match (self, other) {
            (Self::Any, Self::Any) => return Relation::Equal,
            (Self::Any, _) => return Relation::Superset,
            (_, Self::Any) => return Relation::Subset,
            (Self::V4 { src: s1, dst: d1 }, Self::V4 { src: s2, dst: d2 }) => {
                product.add(s1.relation(s2));
                product.add(d1.relation(d2));
            }
            (Self::V6 { src: s1, dst: d1 }, Self::V6 { src: s2, dst: d2 }) => {
                product.add(s1.relation(s2));
                product.add(d1.relation(d2));
            }
            _ => return Relation::Disjoint,
        }
        product.finish()
    }

    /// `true` if neither side restricts the address within its IP version.
    fn is_unrestricted(&self) -> bool {
        match self {
            Self::Any => true,
            Self::V4 { src, dst } => src.is_any() && dst.is_any(),
            Self::V6 { src, dst } => src.is_any() && dst.is_any(),
        }
    }
}

/// One validated policy rule.
///
/// The match set is the product direction x addresses x protocol x source ports
/// x destination ports; anything not constrained matches everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rule {
    action: Action,
    direction: Option<Direction>,
    protocol: Option<IpProtocol>,
    addresses: Addresses,
    src_ports: PortRange,
    dst_ports: PortRange,
}

impl Rule {
    /// Starts a rule that matches every flow; narrow it with the builder.
    pub const fn builder(action: Action) -> RuleBuilder {
        RuleBuilder {
            action,
            direction: None,
            protocol: None,
            src: Net::Any,
            dst: Net::Any,
            src_ports: PortRange::ANY,
            dst_ports: PortRange::ANY,
        }
    }

    /// Action of the rule.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// Required direction, or `None` for both.
    #[must_use]
    pub const fn direction(&self) -> Option<Direction> {
        self.direction
    }

    /// Required protocol, or `None` for every protocol.
    #[must_use]
    pub const fn protocol(&self) -> Option<IpProtocol> {
        self.protocol
    }

    /// Source network. If the rule names a network on either side, an
    /// unrestricted side is reported as `/0` of the same IP version.
    #[must_use]
    pub const fn src(&self) -> Net {
        match self.addresses {
            Addresses::Any => Net::Any,
            Addresses::V4 { src, .. } => Net::V4(src),
            Addresses::V6 { src, .. } => Net::V6(src),
        }
    }

    /// Destination network (see [`Rule::src`] for unrestricted sides).
    #[must_use]
    pub const fn dst(&self) -> Net {
        match self.addresses {
            Addresses::Any => Net::Any,
            Addresses::V4 { dst, .. } => Net::V4(dst),
            Addresses::V6 { dst, .. } => Net::V6(dst),
        }
    }

    /// Source ports ([`PortRange::ANY`] if unconstrained).
    #[must_use]
    pub const fn src_ports(&self) -> PortRange {
        self.src_ports
    }

    /// Destination ports ([`PortRange::ANY`] if unconstrained).
    #[must_use]
    pub const fn dst_ports(&self) -> PortRange {
        self.dst_ports
    }

    /// Tests the rule against one flow.
    ///
    /// A rule that names ports never yields [`RuleMatch::Match`] for a flow
    /// whose ports are not known, and a rule that names a protocol never does so
    /// for a flow whose protocol is not known.
    #[must_use]
    pub fn match_flow(&self, flow: &Flow) -> RuleMatch {
        if self.direction.is_some_and(|d| d != flow.direction()) || !self.addresses.contains(flow) {
            return RuleMatch::NoMatch;
        }
        // Without a protocol the rule cannot constrain ports (enforced by `build`).
        let Some(required) = self.protocol else {
            return RuleMatch::Match;
        };
        let (seen, ports) = match flow.transport() {
            Transport::Ports { protocol, src, dst } => (protocol, Some((src, dst))),
            Transport::Protocol(protocol) => (protocol, None),
            Transport::Unknown => return RuleMatch::Undetermined,
        };
        if seen != required {
            return RuleMatch::NoMatch;
        }
        if self.src_ports.is_any() && self.dst_ports.is_any() {
            return RuleMatch::Match;
        }
        match ports {
            None => RuleMatch::Undetermined,
            Some((src, dst)) if self.src_ports.contains(src) && self.dst_ports.contains(dst) => {
                RuleMatch::Match
            }
            Some(_) => RuleMatch::NoMatch,
        }
    }

    /// Set relation of this rule's match set to `other`'s. Actions are ignored.
    #[must_use]
    pub fn relation(&self, other: &Self) -> Relation {
        let mut product = ProductRelation::new();
        product.add(optional_relation(self.direction, other.direction));
        product.add(optional_relation(self.protocol, other.protocol));
        product.add(self.addresses.relation(&other.addresses));
        product.add(self.src_ports.relation(&other.src_ports));
        product.add(self.dst_ports.relation(&other.dst_ports));
        product.finish()
    }

    /// `true` if every flow that matches `other` also matches this rule.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        other.relation(self).is_within()
    }

    /// Allow rule that restricts neither address side nor the service: any
    /// protocol, or TCP/UDP with every destination port. A source port
    /// constraint does not count as a restriction because the sender picks it.
    pub(crate) fn is_overly_broad_allow(&self) -> bool {
        self.action == Action::Allow
            && self.addresses.is_unrestricted()
            && match self.protocol {
                None => true,
                Some(IpProtocol::TCP | IpProtocol::UDP) => self.dst_ports.is_any(),
                Some(_) => false,
            }
    }
}

impl fmt::Display for Rule {
    /// Canonical text-grammar form, accepted by [`crate::RuleSet::parse`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.action)?;
        if let Some(direction) = self.direction {
            write!(f, " dir {direction}")?;
        }
        if let Some(protocol) = self.protocol {
            write!(f, " proto {protocol}")?;
        }
        if self.addresses != Addresses::Any {
            write!(f, " src {} dst {}", self.src(), self.dst())?;
        }
        if !self.src_ports.is_any() {
            write!(f, " sport {}", self.src_ports)?;
        }
        if !self.dst_ports.is_any() {
            write!(f, " dport {}", self.dst_ports)?;
        }
        Ok(())
    }
}

/// Builder for [`Rule`]; created by [`Rule::builder`].
#[derive(Debug, Clone, Copy)]
#[must_use = "a builder does nothing until `build` is called"]
pub struct RuleBuilder {
    action: Action,
    direction: Option<Direction>,
    protocol: Option<IpProtocol>,
    src: Net,
    dst: Net,
    src_ports: PortRange,
    dst_ports: PortRange,
}

impl RuleBuilder {
    /// Restricts the rule to one direction.
    pub const fn direction(mut self, direction: Direction) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Restricts the rule to one protocol.
    pub const fn protocol(mut self, protocol: IpProtocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Restricts the source address.
    pub const fn src(mut self, net: Net) -> Self {
        self.src = net;
        self
    }

    /// Restricts the destination address.
    pub const fn dst(mut self, net: Net) -> Self {
        self.dst = net;
        self
    }

    /// Restricts the source port (TCP and UDP rules only).
    pub const fn src_ports(mut self, ports: PortRange) -> Self {
        self.src_ports = ports;
        self
    }

    /// Restricts the destination port (TCP and UDP rules only).
    pub const fn dst_ports(mut self, ports: PortRange) -> Self {
        self.dst_ports = ports;
        self
    }

    /// Validates and builds the rule.
    ///
    /// # Errors
    ///
    /// [`Error::AddressFamilyMismatch`] if one side is IPv4 and the other IPv6;
    /// [`Error::PortsRequireTcpOrUdp`] if ports are constrained and the protocol
    /// is not TCP or UDP.
    pub fn build(self) -> Result<Rule, Error> {
        let has_ports = !(self.src_ports.is_any() && self.dst_ports.is_any());
        if has_ports && !matches!(self.protocol, Some(IpProtocol::TCP | IpProtocol::UDP)) {
            return Err(Error::PortsRequireTcpOrUdp);
        }
        Ok(Rule {
            action: self.action,
            direction: self.direction,
            protocol: self.protocol,
            addresses: Addresses::new(self.src, self.dst)?,
            src_ports: self.src_ports,
            dst_ports: self.dst_ports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn net(text: &str) -> Net {
        Net::parse(text).unwrap()
    }

    fn flow(src: &str, dst: &str, transport: Transport) -> Flow {
        Flow::new(
            Direction::In,
            src.parse().unwrap(),
            dst.parse().unwrap(),
            transport,
        )
        .unwrap()
    }

    #[test]
    fn build_validates() {
        let ssh = PortRange::single(22);
        assert_eq!(
            Rule::builder(Action::Allow).dst_ports(ssh).build(),
            Err(Error::PortsRequireTcpOrUdp)
        );
        assert_eq!(
            Rule::builder(Action::Allow)
                .protocol(IpProtocol::ICMP)
                .src_ports(ssh)
                .build(),
            Err(Error::PortsRequireTcpOrUdp)
        );
        assert!(Rule::builder(Action::Allow)
            .protocol(IpProtocol::UDP)
            .src_ports(ssh)
            .build()
            .is_ok());
        assert_eq!(
            Rule::builder(Action::Deny)
                .src(net("192.0.2.0/24"))
                .dst(net("2001:db8::/32"))
                .build(),
            Err(Error::AddressFamilyMismatch)
        );
    }

    #[test]
    fn any_side_is_normalised_to_the_named_family() {
        let a = Rule::builder(Action::Deny)
            .src(net("0.0.0.0/0"))
            .build()
            .unwrap();
        let b = Rule::builder(Action::Deny)
            .dst(net("0.0.0.0/0"))
            .build()
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.relation(&b), Relation::Equal);
        assert_eq!(a.dst(), net("0.0.0.0/0"));
        assert_eq!(a.to_string(), "deny src 0.0.0.0/0 dst 0.0.0.0/0");
        let v6 = flow("2001:db8::1", "2001:db8::2", Transport::tcp(1, 2));
        assert_eq!(a.match_flow(&v6), RuleMatch::NoMatch);
    }

    #[test]
    fn port_rule_is_undetermined_without_ports() {
        let rule = Rule::builder(Action::Allow)
            .protocol(IpProtocol::TCP)
            .dst_ports(PortRange::single(22))
            .build()
            .unwrap();
        let check = |t| rule.match_flow(&flow("192.0.2.1", "192.0.2.2", t));
        assert_eq!(check(Transport::tcp(50_000, 22)), RuleMatch::Match);
        assert_eq!(check(Transport::tcp(22, 50_000)), RuleMatch::NoMatch);
        assert_eq!(check(Transport::udp(50_000, 22)), RuleMatch::NoMatch);
        assert_eq!(
            check(Transport::Protocol(IpProtocol::TCP)),
            RuleMatch::Undetermined
        );
        assert_eq!(
            check(Transport::Protocol(IpProtocol::UDP)),
            RuleMatch::NoMatch
        );
        assert_eq!(check(Transport::Unknown), RuleMatch::Undetermined);
    }

    #[test]
    fn portless_rule_matches_without_ports() {
        let tcp = Rule::builder(Action::Allow)
            .protocol(IpProtocol::TCP)
            .build()
            .unwrap();
        let all = Rule::builder(Action::Allow).build().unwrap();
        let fragment = flow(
            "192.0.2.1",
            "192.0.2.2",
            Transport::Protocol(IpProtocol::TCP),
        );
        let opaque = flow("192.0.2.1", "192.0.2.2", Transport::Unknown);
        assert_eq!(tcp.match_flow(&fragment), RuleMatch::Match);
        assert_eq!(tcp.match_flow(&opaque), RuleMatch::Undetermined);
        assert_eq!(all.match_flow(&fragment), RuleMatch::Match);
        assert_eq!(all.match_flow(&opaque), RuleMatch::Match);
    }

    #[test]
    fn overly_broad_definition() {
        let broad = |b: RuleBuilder| b.build().unwrap().is_overly_broad_allow();
        let allow = Rule::builder(Action::Allow);
        let port = PortRange::single(53);
        assert!(broad(allow));
        assert!(broad(allow.direction(Direction::Out)));
        assert!(broad(allow.src(net("::/0"))));
        assert!(broad(allow.protocol(IpProtocol::TCP)));
        assert!(broad(allow.protocol(IpProtocol::UDP).src_ports(port)));
        assert!(!broad(allow.protocol(IpProtocol::UDP).dst_ports(port)));
        assert!(!broad(allow.protocol(IpProtocol::ICMP)));
        assert!(!broad(allow.dst(net("192.0.2.0/24"))));
        assert!(!broad(Rule::builder(Action::Deny)));
    }

    #[test]
    fn display_is_canonical() {
        let rule = Rule::builder(Action::Allow)
            .direction(Direction::In)
            .protocol(IpProtocol::TCP)
            .src(net("198.51.100.0/24"))
            .src_ports(PortRange::new(1024, 65535).unwrap())
            .dst_ports(PortRange::single(22))
            .build()
            .unwrap();
        assert_eq!(
            rule.to_string(),
            "allow dir in proto tcp src 198.51.100.0/24 dst 0.0.0.0/0 sport 1024-65535 dport 22"
        );
        let all = Rule::builder(Action::Deny).build().unwrap();
        assert_eq!(all.to_string(), "deny");
    }
}
