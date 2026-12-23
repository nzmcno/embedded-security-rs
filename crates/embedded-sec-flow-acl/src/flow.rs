//! Observed flow tuples.

use core::fmt;
use core::net::IpAddr;

use crate::Error;

/// Direction of a flow relative to the observed device or segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Towards the protected side.
    In,
    /// Away from the protected side.
    Out,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::In => "in",
            Self::Out => "out",
        })
    }
}

/// Upper-layer protocol number (IANA "Assigned Internet Protocol Numbers").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpProtocol(pub u8);

impl IpProtocol {
    /// ICMP (1).
    pub const ICMP: Self = Self(1);
    /// TCP (6).
    pub const TCP: Self = Self(6);
    /// UDP (17).
    pub const UDP: Self = Self(17);
    /// ICMPv6 (58).
    pub const ICMPV6: Self = Self(58);
}

impl fmt::Display for IpProtocol {
    /// Text-grammar form: `tcp`, `udp`, `icmp`, `icmpv6` or the decimal number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ICMP => f.write_str("icmp"),
            Self::TCP => f.write_str("tcp"),
            Self::UDP => f.write_str("udp"),
            Self::ICMPV6 => f.write_str("icmpv6"),
            Self(other) => write!(f, "{other}"),
        }
    }
}

/// What the observer could see above the IP layer.
///
/// Do not substitute port `0` (or any placeholder) for ports that were not
/// visible: `0` is a real value that rules can match. Use
/// [`Transport::Protocol`] or [`Transport::Unknown`] instead, so that rules
/// depending on the missing value are treated as undetermined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Protocol and both ports were observed.
    Ports {
        /// Upper-layer protocol.
        protocol: IpProtocol,
        /// Source port.
        src: u16,
        /// Destination port.
        dst: u16,
    },
    /// The protocol is known but no ports are: a protocol without ports, a
    /// non-first IP fragment, or a packet truncated before the port fields.
    Protocol(IpProtocol),
    /// Not even the upper-layer protocol is known, e.g. a non-first IPv6
    /// fragment whose Fragment header names another extension header
    /// (RFC 8200 section 4.5).
    Unknown,
}

impl Transport {
    /// TCP with both ports known.
    #[must_use]
    pub const fn tcp(src: u16, dst: u16) -> Self {
        Self::Ports {
            protocol: IpProtocol::TCP,
            src,
            dst,
        }
    }

    /// UDP with both ports known.
    #[must_use]
    pub const fn udp(src: u16, dst: u16) -> Self {
        Self::Ports {
            protocol: IpProtocol::UDP,
            src,
            dst,
        }
    }
}

/// One observed flow: direction, addresses of a single IP version, and transport.
///
/// `Debug` omits the addresses, which may identify hosts or people.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    direction: Direction,
    src: IpAddr,
    dst: IpAddr,
    transport: Transport,
}

impl Flow {
    /// Builds a flow.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are kept as IPv6 and match
    /// only IPv6 rules; see [`Flow::canonical`].
    ///
    /// # Errors
    ///
    /// [`Error::MixedFlowFamilies`] if one address is IPv4 and the other IPv6.
    pub const fn new(
        direction: Direction,
        src: IpAddr,
        dst: IpAddr,
        transport: Transport,
    ) -> Result<Self, Error> {
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(Error::MixedFlowFamilies);
        }
        Ok(Self {
            direction,
            src,
            dst,
            transport,
        })
    }

    /// Direction.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// Source address.
    #[must_use]
    pub const fn src(&self) -> IpAddr {
        self.src
    }

    /// Destination address.
    #[must_use]
    pub const fn dst(&self) -> IpAddr {
        self.dst
    }

    /// Transport information.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// `true` if either address is IPv4-mapped IPv6 (`::ffff:0:0/96`, RFC 4291
    /// section 2.5.5.2). Such addresses are not expected on the wire
    /// (RFC 4942 section 2.2) and are worth reporting in their own right.
    #[must_use]
    pub const fn has_ipv4_mapped_address(&self) -> bool {
        is_mapped(self.src) || is_mapped(self.dst)
    }

    /// The same flow with IPv4-mapped IPv6 addresses replaced by the IPv4
    /// addresses they embed; flows without mapped addresses are unchanged.
    ///
    /// Without this step a flow written as `::ffff:192.0.2.1` is not matched by
    /// rules for `192.0.2.0/24`, which lets it bypass IPv4 deny rules.
    ///
    /// Normalising is right for sources that write IPv4 peers in mapped form,
    /// such as logs of dual-stack sockets. It is risky for packets that carried
    /// mapped addresses on the wire: a forged `::ffff:a.b.c.d` source would then
    /// match IPv4 *allow* rules. Treat those as suspect instead.
    ///
    /// Other embeddings (IPv4-compatible `::a.b.c.d`, NAT64, 6to4) are not
    /// converted.
    ///
    /// # Errors
    ///
    /// [`Error::MixedFlowFamilies`] if only one of the two addresses is mapped:
    /// the flow has no consistent IPv4 form.
    pub const fn canonical(&self) -> Result<Self, Error> {
        Self::new(
            self.direction,
            self.src.to_canonical(),
            self.dst.to_canonical(),
            self.transport,
        )
    }
}

const fn is_mapped(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(a) => a.to_ipv4_mapped().is_some(),
    }
}

impl fmt::Debug for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flow")
            .field("direction", &self.direction)
            .field("ip_version", &if self.src.is_ipv4() { 4u8 } else { 6 })
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    fn flow(src: &str, dst: &str) -> Result<Flow, Error> {
        Flow::new(
            Direction::In,
            src.parse().unwrap(),
            dst.parse().unwrap(),
            Transport::tcp(50_000, 22),
        )
    }

    #[test]
    fn mixed_families_are_rejected() {
        assert_eq!(flow("192.0.2.1", "2001:db8::1"), Err(Error::MixedFlowFamilies));
        assert_eq!(flow("2001:db8::1", "192.0.2.1"), Err(Error::MixedFlowFamilies));
        assert!(flow("192.0.2.1", "192.0.2.2").is_ok());
        assert!(flow("2001:db8::1", "2001:db8::2").is_ok());
    }

    #[test]
    fn canonical_unmaps_both_sides_only() {
        let mapped = flow("::ffff:192.0.2.1", "::ffff:198.51.100.1").unwrap();
        assert!(mapped.has_ipv4_mapped_address());
        assert_eq!(mapped.canonical(), flow("192.0.2.1", "198.51.100.1"));

        let half = flow("::ffff:192.0.2.1", "2001:db8::1").unwrap();
        assert!(half.has_ipv4_mapped_address());
        assert_eq!(half.canonical(), Err(Error::MixedFlowFamilies));

        for (src, dst) in [
            ("192.0.2.1", "192.0.2.2"),
            ("2001:db8::1", "2001:db8::2"),
            // IPv4-compatible (deprecated) is not IPv4-mapped.
            ("::192.0.2.1", "::192.0.2.2"),
        ] {
            let plain = flow(src, dst).unwrap();
            assert!(!plain.has_ipv4_mapped_address());
            assert_eq!(plain.canonical(), Ok(plain));
        }
    }

    #[test]
    fn debug_omits_addresses() {
        let shown = format!("{:?}", flow("192.0.2.1", "198.51.100.77").unwrap());
        assert!(!shown.contains("192.0.2.1") && !shown.contains("198.51.100.77"));
        assert!(shown.contains("ip_version: 4"));
    }

    #[test]
    fn protocol_display() {
        assert_eq!(IpProtocol::TCP.to_string(), "tcp");
        assert_eq!(IpProtocol::UDP.to_string(), "udp");
        assert_eq!(IpProtocol::ICMP.to_string(), "icmp");
        assert_eq!(IpProtocol::ICMPV6.to_string(), "icmpv6");
        assert_eq!(IpProtocol(47).to_string(), "47");
    }
}
