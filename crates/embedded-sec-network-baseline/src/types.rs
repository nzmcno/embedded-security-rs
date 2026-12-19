//! Identifier and metadata value types.

use core::fmt;
use core::net::IpAddr;

/// IEEE 802 48-bit MAC address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Wraps six octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the six octets.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

/// Identity of a host as far as it is known: MAC, IP, or both.
///
/// Matching (see [`HostId::matches`]) compares only the fields present on
/// both sides, so an empty identity cannot exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostId {
    /// Only the MAC address is known.
    Mac(MacAddr),
    /// Only the IP address is known.
    Ip(IpAddr),
    /// Both MAC and IP address are known.
    MacIp(MacAddr, IpAddr),
}

impl HostId {
    /// MAC address, if part of this identity.
    #[must_use]
    pub const fn mac(&self) -> Option<MacAddr> {
        match self {
            Self::Mac(mac) | Self::MacIp(mac, _) => Some(*mac),
            Self::Ip(_) => None,
        }
    }

    /// IP address, if part of this identity.
    #[must_use]
    pub const fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) | Self::MacIp(_, ip) => Some(*ip),
            Self::Mac(_) => None,
        }
    }

    /// Returns `true` if `observed` is consistent with this (expected)
    /// identity: at least one field is present on both sides and every
    /// field present on both sides is equal.
    ///
    /// Examples: expected `MacIp(m, i)` matches observed `Mac(m)`, `Ip(i)`
    /// and `MacIp(m, i)`, but not `MacIp(m, other_ip)`. Expected `Mac(m)`
    /// never matches observed `Ip(_)` (nothing comparable).
    #[must_use]
    pub fn matches(&self, observed: &HostId) -> bool {
        let mac = match (self.mac(), observed.mac()) {
            (Some(a), Some(b)) => Some(a == b),
            _ => None,
        };
        let ip = match (self.ip(), observed.ip()) {
            (Some(a), Some(b)) => Some(a == b),
            _ => None,
        };
        match (mac, ip) {
            (None, None) => false,
            (Some(m), None) => m,
            (None, Some(i)) => i,
            (Some(m), Some(i)) => m && i,
        }
    }
}

/// A transport service: address, IP protocol number and port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Service {
    /// Host address offering the service.
    pub ip: IpAddr,
    /// IP protocol number (6 = TCP, 17 = UDP, ...).
    pub protocol: u8,
    /// Port number.
    pub port: u16,
}

impl Service {
    /// Builds a service tuple.
    #[must_use]
    pub const fn new(ip: IpAddr, protocol: u8, port: u16) -> Self {
        Self { ip, protocol, port }
    }
}

/// A protocol identifier at link or network layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// IEEE 802 EtherType (e.g. 0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6).
    EtherType(u16),
    /// IP protocol number (e.g. 1 ICMP, 6 TCP, 17 UDP).
    Ip(u8),
}

/// One unit of observed metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Observation {
    /// A host was seen (e.g. as a packet source or in an ARP/DHCP message).
    Host(HostId),
    /// A service was seen in use (e.g. a server port answering).
    Service(Service),
    /// A protocol was seen on the network.
    Protocol(Protocol),
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;
    use std::format;

    const M1: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
    const M2: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x02]);
    const I1: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const I2: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

    #[test]
    fn mac_display_is_lowercase_colon_hex() {
        assert_eq!(format!("{}", MacAddr([0x02, 0xAB, 0, 0, 0, 0xFF])), "02:ab:00:00:00:ff");
        assert_eq!(format!("{M1:?}"), "MacAddr(02:00:00:00:00:01)");
    }

    #[test]
    fn host_matching_table() {
        let both = HostId::MacIp(M1, I1);
        assert!(both.matches(&HostId::Mac(M1)));
        assert!(both.matches(&HostId::Ip(I1)));
        assert!(both.matches(&HostId::MacIp(M1, I1)));
        assert!(!both.matches(&HostId::MacIp(M1, I2)), "known MAC with unexpected IP");
        assert!(!both.matches(&HostId::MacIp(M2, I1)), "known IP with unexpected MAC");
        assert!(!both.matches(&HostId::Mac(M2)));

        let mac_only = HostId::Mac(M1);
        assert!(mac_only.matches(&HostId::MacIp(M1, I2)));
        assert!(!mac_only.matches(&HostId::Ip(I1)), "nothing comparable");

        let ip_only = HostId::Ip(I1);
        assert!(ip_only.matches(&HostId::MacIp(M2, I1)));
        assert!(!ip_only.matches(&HostId::Mac(M1)));
    }
}
