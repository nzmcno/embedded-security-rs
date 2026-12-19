//! Flow keys, address pairs, directions and TCP flags.

use core::net::{Ipv4Addr, Ipv6Addr};
use core::ops::BitOr;

/// IANA "Assigned Internet Protocol Numbers" used by this crate.
///
/// Source: <https://www.iana.org/assignments/protocol-numbers/>.
pub mod ip_protocol {
    /// Internet Control Message Protocol (IPv4).
    pub const ICMP: u8 = 1;
    /// Transmission Control Protocol.
    pub const TCP: u8 = 6;
    /// User Datagram Protocol.
    pub const UDP: u8 = 17;
    /// ICMP for IPv6.
    pub const ICMPV6: u8 = 58;
}

/// Source and destination addresses of one packet.
///
/// Both addresses always have the same IP version, so a mixed IPv4/IPv6 key
/// cannot be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpPair {
    /// IPv4 source and destination.
    V4 {
        /// Source address.
        src: Ipv4Addr,
        /// Destination address.
        dst: Ipv4Addr,
    },
    /// IPv6 source and destination.
    V6 {
        /// Source address.
        src: Ipv6Addr,
        /// Destination address.
        dst: Ipv6Addr,
    },
}

impl IpPair {
    /// Returns the pair with source and destination swapped.
    #[must_use]
    pub const fn reversed(self) -> Self {
        match self {
            Self::V4 { src, dst } => Self::V4 { src: dst, dst: src },
            Self::V6 { src, dst } => Self::V6 { src: dst, dst: src },
        }
    }

    /// Returns `true` for an IPv4 pair.
    #[must_use]
    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4 { .. })
    }
}

/// Direction of a packet relative to the flow record it was accounted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Same orientation as the first packet seen for the flow.
    Forward,
    /// Opposite orientation (responder to originator).
    Reverse,
}

/// Five-tuple identifying one direction of an IP conversation.
///
/// For protocols without ports (ICMP, ESP, ...) callers pass `0` for both
/// ports. Non-first IP fragments also carry no ports and are keyed with `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    ip: IpPair,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
}

impl FlowKey {
    /// Builds a key from an address pair, ports and IP protocol number.
    #[must_use]
    pub const fn new(ip: IpPair, src_port: u16, dst_port: u16, protocol: u8) -> Self {
        Self {
            ip,
            src_port,
            dst_port,
            protocol,
        }
    }

    /// Builds an IPv4 key.
    #[must_use]
    pub const fn ipv4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        protocol: u8,
    ) -> Self {
        Self::new(IpPair::V4 { src, dst }, src_port, dst_port, protocol)
    }

    /// Builds an IPv6 key.
    #[must_use]
    pub const fn ipv6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        protocol: u8,
    ) -> Self {
        Self::new(IpPair::V6 { src, dst }, src_port, dst_port, protocol)
    }

    /// Address pair.
    #[must_use]
    pub const fn ip(&self) -> IpPair {
        self.ip
    }

    /// Source port (`0` when the protocol has no ports).
    #[must_use]
    pub const fn src_port(&self) -> u16 {
        self.src_port
    }

    /// Destination port (`0` when the protocol has no ports).
    #[must_use]
    pub const fn dst_port(&self) -> u16 {
        self.dst_port
    }

    /// IP protocol number (IPv4 "protocol" / IPv6 final "next header").
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Returns the key of the opposite direction.
    #[must_use]
    pub const fn reversed(&self) -> Self {
        Self {
            ip: self.ip.reversed(),
            src_port: self.dst_port,
            dst_port: self.src_port,
            protocol: self.protocol,
        }
    }

    /// Returns how `packet` relates to the flow identified by `self`.
    ///
    /// `Some(Direction::Forward)` if `packet` has the same orientation,
    /// `Some(Direction::Reverse)` if it is the reply direction, `None` if it
    /// belongs to another flow. A key that equals its own reverse (same
    /// endpoint on both sides) always matches as `Forward`.
    #[must_use]
    pub fn matches(&self, packet: &FlowKey) -> Option<Direction> {
        if self == packet {
            Some(Direction::Forward)
        } else if *self == packet.reversed() {
            Some(Direction::Reverse)
        } else {
            None
        }
    }
}

/// Raw TCP flags octet (byte 13 of the TCP header).
///
/// Bit positions from RFC 9293 §3.1 (CWR/ECE from RFC 3168 §23.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);
    /// FIN, bit 0x01.
    pub const FIN: Self = Self(0x01);
    /// SYN, bit 0x02.
    pub const SYN: Self = Self(0x02);
    /// RST, bit 0x04.
    pub const RST: Self = Self(0x04);
    /// PSH, bit 0x08.
    pub const PSH: Self = Self(0x08);
    /// ACK, bit 0x10.
    pub const ACK: Self = Self(0x10);
    /// URG, bit 0x20.
    pub const URG: Self = Self(0x20);
    /// ECE, bit 0x40.
    pub const ECE: Self = Self(0x40);
    /// CWR, bit 0x80.
    pub const CWR: Self = Self(0x80);

    /// Wraps a raw flags octet. Every bit pattern is accepted.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw flags octet.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if every flag in `other` is also set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the union of both flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for TcpFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    #[test]
    fn reversed_twice_is_identity() {
        let k = FlowKey::ipv4(A, B, 50_000, 80, ip_protocol::TCP);
        assert_eq!(k.reversed().reversed(), k);
        assert_eq!(k.reversed().src_port(), 80);
        assert_eq!(k.reversed().dst_port(), 50_000);
        assert_eq!(k.reversed().ip(), IpPair::V4 { src: B, dst: A });
    }

    #[test]
    fn matches_reports_direction() {
        let k = FlowKey::ipv4(A, B, 50_000, 80, ip_protocol::TCP);
        assert_eq!(k.matches(&k), Some(Direction::Forward));
        assert_eq!(k.matches(&k.reversed()), Some(Direction::Reverse));
        let other_port = FlowKey::ipv4(A, B, 50_001, 80, ip_protocol::TCP);
        assert_eq!(k.matches(&other_port), None);
        let other_proto = FlowKey::ipv4(A, B, 50_000, 80, ip_protocol::UDP);
        assert_eq!(k.matches(&other_proto), None);
    }

    #[test]
    fn self_talk_key_matches_forward() {
        let k = FlowKey::ipv4(A, A, 7, 7, ip_protocol::UDP);
        assert_eq!(k.matches(&k.reversed()), Some(Direction::Forward));
    }

    #[test]
    fn ipv4_and_ipv6_keys_never_match() {
        let v4 = FlowKey::ipv4(A, B, 1, 2, ip_protocol::UDP);
        let v6 = FlowKey::ipv6(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
            1,
            2,
            ip_protocol::UDP,
        );
        assert_eq!(v4.matches(&v6), None);
        assert!(v4.ip().is_ipv4());
        assert!(!v6.ip().is_ipv4());
    }

    #[test]
    fn tcp_flags_bits() {
        let f = TcpFlags::SYN | TcpFlags::ACK;
        assert_eq!(f.bits(), 0x12);
        assert!(f.contains(TcpFlags::SYN));
        assert!(f.contains(TcpFlags::ACK));
        assert!(!f.contains(TcpFlags::FIN));
        assert!(f.contains(TcpFlags::NONE));
        assert_eq!(TcpFlags::from_bits(0xFF).bits(), 0xFF);
        assert_eq!(TcpFlags::default(), TcpFlags::NONE);
    }
}
