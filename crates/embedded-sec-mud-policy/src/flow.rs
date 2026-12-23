//! Observed flows.

use core::fmt;
use core::net::IpAddr;

use crate::acl::{Direction, ICMP, ICMPV6, TCP, UDP};
use crate::network::IpFamily;

/// Why a [`Flow`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlowError {
    /// One address is IPv4 and the other IPv6.
    MixedFamilies,
    /// An address is an IPv4-mapped IPv6 address (`::ffff:0:0/96`).
    ///
    /// Such a flow would not be matched by IPv4 entries. If the source of the data writes IPv4
    /// peers in this form, as dual-stack sockets do, convert with [`IpAddr::to_canonical`]. If
    /// the address was seen on the wire, treat the packet as suspect (RFC 4942 section 2.2).
    Ipv4Mapped,
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MixedFamilies => "flow mixes ipv4 and ipv6 addresses",
            Self::Ipv4Mapped => "flow has an ipv4-mapped ipv6 address",
        })
    }
}

impl core::error::Error for FlowError {}

/// What is known about the transport of a flow. Ports are named by owner, not by source and
/// destination, so they are the same in both directions.
///
/// Never use a placeholder such as port 0 for something that was not observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// The protocol is not known.
    Unknown,
    /// Only the IP protocol number is known, for example for a later fragment, or the
    /// protocol has no ports. For IPv6, use the number of the upper layer.
    Protocol(u8),
    /// TCP with both ports.
    Tcp {
        /// Port of the Thing.
        thing_port: u16,
        /// Port of its peer.
        remote_port: u16,
    },
    /// UDP with both ports.
    Udp {
        /// Port of the Thing.
        thing_port: u16,
        /// Port of its peer.
        remote_port: u16,
    },
    /// ICMP, or ICMPv6 for a flow with IPv6 addresses.
    Icmp {
        /// ICMP type.
        icmp_type: u8,
        /// ICMP code.
        code: u8,
    },
}

/// One direction of an observed flow, or a single packet, between a Thing and a peer.
///
/// The direction and the initiator are unknown until they are set. Say what was observed and
/// leave the rest unknown: evaluation then tells whether it matters.
///
/// `Debug` does not print the addresses.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    thing: IpAddr,
    remote: IpAddr,
    transport: Transport,
    direction: Option<Direction>,
    initiator: Option<Direction>,
}

impl Flow {
    /// Creates a flow with unknown direction and initiator.
    ///
    /// # Errors
    ///
    /// [`FlowError::Ipv4Mapped`] or [`FlowError::MixedFamilies`].
    pub const fn new(
        thing: IpAddr,
        remote: IpAddr,
        transport: Transport,
    ) -> Result<Self, FlowError> {
        if is_mapped(thing) || is_mapped(remote) {
            return Err(FlowError::Ipv4Mapped);
        }
        if thing.is_ipv4() != remote.is_ipv4() {
            return Err(FlowError::MixedFamilies);
        }
        Ok(Self {
            thing,
            remote,
            transport,
            direction: None,
            initiator: None,
        })
    }

    /// Sets the direction in which the packets travel.
    ///
    /// The two directions of a conversation are judged by different policies. Evaluate both.
    #[must_use]
    pub const fn with_direction(mut self, direction: Direction) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Sets who opened the TCP connection: [`Direction::FromDevice`] if the Thing did.
    ///
    /// Set it only if the opening of the connection was observed. A port number is not
    /// evidence.
    #[must_use]
    pub const fn with_initiator(mut self, initiator: Direction) -> Self {
        self.initiator = Some(initiator);
        self
    }

    /// Address of the Thing.
    #[must_use]
    pub const fn thing(&self) -> IpAddr {
        self.thing
    }

    /// Address of the peer.
    #[must_use]
    pub const fn remote(&self) -> IpAddr {
        self.remote
    }

    /// Transport information.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// Direction, if known.
    #[must_use]
    pub const fn direction(&self) -> Option<Direction> {
        self.direction
    }

    /// Initiator of the TCP connection, if known.
    #[must_use]
    pub const fn initiator(&self) -> Option<Direction> {
        self.initiator
    }

    /// IP version.
    #[must_use]
    pub const fn family(&self) -> IpFamily {
        IpFamily::of(self.remote)
    }

    pub(crate) const fn protocol(&self) -> Option<u8> {
        match self.transport {
            Transport::Unknown => None,
            Transport::Protocol(protocol) => Some(protocol),
            Transport::Tcp { .. } => Some(TCP),
            Transport::Udp { .. } => Some(UDP),
            Transport::Icmp { .. } => Some(match self.family() {
                IpFamily::V4 => ICMP,
                IpFamily::V6 => ICMPV6,
            }),
        }
    }

    /// Ports as (Thing, peer).
    pub(crate) const fn ports(&self) -> Option<(u16, u16)> {
        match self.transport {
            Transport::Tcp {
                thing_port,
                remote_port,
            }
            | Transport::Udp {
                thing_port,
                remote_port,
            } => Some((thing_port, remote_port)),
            _ => None,
        }
    }

    /// ICMP (type, code).
    pub(crate) const fn icmp(&self) -> Option<(u8, u8)> {
        match self.transport {
            Transport::Icmp { icmp_type, code } => Some((icmp_type, code)),
            _ => None,
        }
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
            .field("family", &self.family())
            .field("transport", &self.transport)
            .field("direction", &self.direction)
            .field("initiator", &self.initiator)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const WEB: Transport = Transport::Tcp {
        thing_port: 50_000,
        remote_port: 443,
    };

    fn flow(thing: &str, remote: &str, transport: Transport) -> Result<Flow, FlowError> {
        Flow::new(thing.parse().unwrap(), remote.parse().unwrap(), transport)
    }

    #[test]
    fn address_checks() {
        assert!(flow("192.0.2.1", "198.51.100.1", WEB).is_ok());
        assert!(flow("2001:db8::1", "2001:db8::2", WEB).is_ok());
        assert_eq!(
            flow("192.0.2.1", "2001:db8::2", WEB),
            Err(FlowError::MixedFamilies)
        );
        for (thing, remote) in [
            ("::ffff:192.0.2.1", "::ffff:198.51.100.1"),
            ("192.0.2.1", "::ffff:198.51.100.1"),
            ("::ffff:192.0.2.1", "2001:db8::2"),
        ] {
            assert_eq!(flow(thing, remote, WEB), Err(FlowError::Ipv4Mapped));
        }
    }

    #[test]
    fn unknown_until_set() {
        let plain = flow("192.0.2.1", "198.51.100.1", WEB).unwrap();
        assert_eq!((plain.direction(), plain.initiator()), (None, None));
        let set = plain
            .with_direction(Direction::ToDevice)
            .with_initiator(Direction::FromDevice);
        assert_eq!(set.direction(), Some(Direction::ToDevice));
        assert_eq!(set.initiator(), Some(Direction::FromDevice));
    }

    #[test]
    fn protocol_numbers() {
        let ping = Transport::Icmp {
            icmp_type: 8,
            code: 0,
        };
        // The peer's address also serves as the Thing's; only the family matters here.
        let protocol =
            |addr: &str, transport: Transport| flow(addr, addr, transport).unwrap().protocol();
        assert_eq!(protocol("198.51.100.1", ping), Some(1));
        assert_eq!(protocol("2001:db8::2", ping), Some(58));
        assert_eq!(protocol("198.51.100.1", WEB), Some(6));
        assert_eq!(protocol("198.51.100.1", Transport::Protocol(47)), Some(47));
        assert_eq!(protocol("198.51.100.1", Transport::Unknown), None);
    }

    #[test]
    fn debug_omits_addresses() {
        let shown = format!("{:?}", flow("192.0.2.1", "198.51.100.77", WEB).unwrap());
        assert!(!shown.contains("192.0.2.1") && !shown.contains("198.51.100.77"));
        assert!(shown.contains("V4"));
    }
}
