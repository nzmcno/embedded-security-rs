//! What the caller knows about a packet besides its bytes.

/// How the packet was carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Transport {
    /// Not known. Assessed like UDP.
    #[default]
    Unknown,
    /// UDP without DTLS.
    Udp,
    /// TCP without TLS (RFC 6613).
    Tcp,
    /// TLS over TCP (RFC 6614), after decryption by the caller's own endpoint.
    Tls,
    /// DTLS over UDP (RFC 7360), after decryption by the caller's own endpoint.
    Dtls,
    /// RADIUS/1.1 inside TLS or DTLS (RFC 9765). Such a packet looks the same,
    /// so only the caller can know, from the ALPN negotiation.
    RadiusV11,
}

/// Whether something below RADIUS protects plain UDP or TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Protection {
    /// Not known.
    #[default]
    Unknown,
    /// Nothing does.
    None,
    /// A tunnel with encryption and integrity protection, for example IPsec, on
    /// the whole way between the two RADIUS peers.
    Tunnel,
}

/// Direction of a packet. The client is the side that sends Access-Request: an
/// access point, a switch or a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Direction {
    /// Not known.
    #[default]
    Unknown,
    /// From the client to the server.
    ClientToServer,
    /// From the server to the client.
    ServerToClient,
}

/// UDP or TCP ports of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ports {
    /// Port of the sender.
    pub source: u16,
    /// Port of the receiver.
    pub destination: u16,
}

/// RADIUS service with a port of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    Authentication,
    Accounting,
    DynamicAuthorization,
}

impl Service {
    /// Ports of RFC 2865 section 3, RFC 2866 section 3 and RFC 5176
    /// section 2.1, with the early ones.
    pub(crate) const fn from_port(port: u16) -> Option<Self> {
        match port {
            1812 | 1645 => Some(Self::Authentication),
            1813 | 1646 => Some(Self::Accounting),
            3799 => Some(Self::DynamicAuthorization),
            _ => None,
        }
    }
}

/// How far others on the way can read and change the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Exposure {
    /// Plain RADIUS, and the caller says that nothing protects it.
    Open,
    /// Plain RADIUS or not known, and the caller does not know of a protection.
    Unknown,
    /// Plain RADIUS inside a protected tunnel.
    Tunnel,
    /// RADIUS over TLS or DTLS.
    Tls,
}

impl Exposure {
    /// True unless the caller named a protection.
    #[must_use]
    pub const fn is_exposed(self) -> bool {
        matches!(self, Self::Open | Self::Unknown)
    }

    /// True unless the packet came over TLS or DTLS.
    #[must_use]
    pub const fn is_plain(self) -> bool {
        !matches!(self, Self::Tls)
    }
}

/// Facts from outside the packet. Everything is unknown by default, and unknown
/// facts are judged like the bad case.
///
/// ```rust
/// use embedded_sec_radius_observation::{Context, Exposure, Ports, Protection, Transport};
///
/// let context = Context::new()
///     .with_transport(Transport::Udp)
///     .with_protection(Protection::None)
///     .with_ports(Ports { source: 50000, destination: 1812 });
/// assert_eq!(context.exposure(), Exposure::Open);
/// assert_eq!(Context::new().exposure(), Exposure::Unknown);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Context {
    /// How the packet was carried.
    pub transport: Transport,
    /// Protection below UDP or TCP. Ignored for TLS and DTLS.
    pub protection: Protection,
    /// Direction, if the caller knows which side is the server.
    pub direction: Direction,
    /// Ports, if known.
    pub ports: Option<Ports>,
}

impl Context {
    /// Nothing is known.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            transport: Transport::Unknown,
            protection: Protection::Unknown,
            direction: Direction::Unknown,
            ports: None,
        }
    }

    /// Sets the transport.
    #[must_use]
    pub const fn with_transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }

    /// Sets the protection below the transport.
    #[must_use]
    pub const fn with_protection(mut self, protection: Protection) -> Self {
        self.protection = protection;
        self
    }

    /// Sets the direction.
    #[must_use]
    pub const fn with_direction(mut self, direction: Direction) -> Self {
        self.direction = direction;
        self
    }

    /// Sets the ports.
    #[must_use]
    pub const fn with_ports(mut self, ports: Ports) -> Self {
        self.ports = Some(ports);
        self
    }

    /// Transport and protection together.
    #[must_use]
    pub const fn exposure(&self) -> Exposure {
        match (self.transport, self.protection) {
            (Transport::Tls | Transport::Dtls | Transport::RadiusV11, _) => Exposure::Tls,
            (_, Protection::Tunnel) => Exposure::Tunnel,
            (_, Protection::None) => Exposure::Open,
            (_, Protection::Unknown) => Exposure::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposure_follows_transport_first() {
        for transport in [Transport::Tls, Transport::Dtls, Transport::RadiusV11] {
            for protection in [Protection::Unknown, Protection::None, Protection::Tunnel] {
                let context = Context::new()
                    .with_transport(transport)
                    .with_protection(protection);
                assert_eq!(context.exposure(), Exposure::Tls);
            }
        }
        for transport in [Transport::Unknown, Transport::Udp, Transport::Tcp] {
            let context = Context::new().with_transport(transport);
            assert_eq!(context.exposure(), Exposure::Unknown);
            let open = context.with_protection(Protection::None);
            assert_eq!(open.exposure(), Exposure::Open);
            let tunnel = context.with_protection(Protection::Tunnel);
            assert_eq!(tunnel.exposure(), Exposure::Tunnel);
        }
    }

    #[test]
    fn new_and_default_agree() {
        assert_eq!(Context::new(), Context::default());
    }
}
