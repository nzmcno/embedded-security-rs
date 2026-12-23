//! IPv4/IPv6 CIDR networks (RFC 4632; RFC 4291 section 2.3) and address matchers.
//!
//! IPv4-mapped IPv6 addresses (RFC 4291 section 2.5.5.2) are **not** mapped to
//! IPv4: `::ffff:192.0.2.1` is an IPv6 address and is only contained in IPv6
//! networks such as `::ffff:0:0/96`. See [`crate::Flow::canonical`].

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::decimal;
use crate::relation::Relation;
use crate::Error;

const fn mask_v4(prefix: u8) -> u32 {
    // Callers guarantee prefix <= 32, so the shift amount is 0..=31.
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

const fn mask_v6(prefix: u8) -> u128 {
    // Callers guarantee prefix <= 128, so the shift amount is 0..=127.
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// Relation between two prefixes given as (network bits, prefix length) pairs
/// already reduced by `mask`. Prefixes are either nested or disjoint.
macro_rules! prefix_relation {
    ($a:expr, $pa:expr, $b:expr, $pb:expr, $mask:ident) => {{
        let (a, pa, b, pb) = ($a, $pa, $b, $pb);
        if pa == pb {
            if a == b {
                Relation::Equal
            } else {
                Relation::Disjoint
            }
        } else if pa > pb {
            // `a` is the longer (more specific) prefix.
            if a & $mask(pb) == b {
                Relation::Subset
            } else {
                Relation::Disjoint
            }
        } else if b & $mask(pa) == a {
            Relation::Superset
        } else {
            Relation::Disjoint
        }
    }};
}

/// An IPv4 network: address + prefix length 0..=32, host bits zero.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    /// `0.0.0.0/0`: every IPv4 address.
    pub const ANY: Self = Self {
        network: 0,
        prefix: 0,
    };

    /// Strict constructor.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrefix`] if `prefix > 32`; [`Error::HostBitsSet`] if `addr`
    /// has bits set below the prefix.
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, Error> {
        if prefix > 32 {
            return Err(Error::InvalidPrefix);
        }
        let bits = u32::from_be_bytes(addr.octets());
        if bits & !mask_v4(prefix) != 0 {
            return Err(Error::HostBitsSet);
        }
        Ok(Self {
            network: bits,
            prefix,
        })
    }

    /// Lenient constructor: clears host bits.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrefix`] if `prefix > 32`.
    pub const fn new_masked(addr: Ipv4Addr, prefix: u8) -> Result<Self, Error> {
        if prefix > 32 {
            return Err(Error::InvalidPrefix);
        }
        Ok(Self {
            network: u32::from_be_bytes(addr.octets()) & mask_v4(prefix),
            prefix,
        })
    }

    /// A single host (`/32`).
    #[must_use]
    pub const fn host(addr: Ipv4Addr) -> Self {
        Self {
            network: u32::from_be_bytes(addr.octets()),
            prefix: 32,
        }
    }

    /// `true` if `addr` is inside this network.
    #[must_use]
    pub const fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from_be_bytes(addr.octets()) & mask_v4(self.prefix) == self.network
    }

    /// Network address.
    #[must_use]
    pub const fn network(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            (self.network >> 24) as u8,
            (self.network >> 16) as u8,
            (self.network >> 8) as u8,
            self.network as u8,
        )
    }

    /// Prefix length (0..=32).
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// `true` for `/0` (every IPv4 address).
    #[must_use]
    pub const fn is_any(&self) -> bool {
        self.prefix == 0
    }

    /// Set relation of this network to `other`. Prefixes are always nested or
    /// disjoint, so the result is never [`Relation::Overlap`].
    #[must_use]
    pub fn relation(&self, other: &Self) -> Relation {
        prefix_relation!(self.network, self.prefix, other.network, other.prefix, mask_v4)
    }
}

impl fmt::Debug for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ipv4Cidr({self})")
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

/// An IPv6 network: address + prefix length 0..=128, host bits zero.
///
/// The network is stored as 16 big-endian octets (alignment 1) to keep
/// [`crate::Rule`] small on 32-bit targets; arithmetic converts to `u128`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    network: [u8; 16],
    prefix: u8,
}

impl Ipv6Cidr {
    /// `::/0`: every IPv6 address.
    pub const ANY: Self = Self {
        network: [0; 16],
        prefix: 0,
    };

    /// Strict constructor.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrefix`] if `prefix > 128`; [`Error::HostBitsSet`] if
    /// `addr` has bits set below the prefix.
    pub const fn new(addr: Ipv6Addr, prefix: u8) -> Result<Self, Error> {
        if prefix > 128 {
            return Err(Error::InvalidPrefix);
        }
        let octets = addr.octets();
        if u128::from_be_bytes(octets) & !mask_v6(prefix) != 0 {
            return Err(Error::HostBitsSet);
        }
        Ok(Self {
            network: octets,
            prefix,
        })
    }

    /// Lenient constructor: clears host bits.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPrefix`] if `prefix > 128`.
    pub const fn new_masked(addr: Ipv6Addr, prefix: u8) -> Result<Self, Error> {
        if prefix > 128 {
            return Err(Error::InvalidPrefix);
        }
        let bits = u128::from_be_bytes(addr.octets()) & mask_v6(prefix);
        Ok(Self {
            network: bits.to_be_bytes(),
            prefix,
        })
    }

    /// A single host (`/128`).
    #[must_use]
    pub const fn host(addr: Ipv6Addr) -> Self {
        Self {
            network: addr.octets(),
            prefix: 128,
        }
    }

    const fn bits(&self) -> u128 {
        u128::from_be_bytes(self.network)
    }

    /// `true` if `addr` is inside this network.
    #[must_use]
    pub const fn contains(&self, addr: Ipv6Addr) -> bool {
        u128::from_be_bytes(addr.octets()) & mask_v6(self.prefix) == self.bits()
    }

    /// Network address.
    #[must_use]
    pub const fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.bits())
    }

    /// Prefix length (0..=128).
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// `true` for `/0` (every IPv6 address).
    #[must_use]
    pub const fn is_any(&self) -> bool {
        self.prefix == 0
    }

    /// Set relation of this network to `other` (never [`Relation::Overlap`]).
    #[must_use]
    pub fn relation(&self, other: &Self) -> Relation {
        prefix_relation!(self.bits(), self.prefix, other.bits(), other.prefix, mask_v6)
    }
}

impl fmt::Debug for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ipv6Cidr({self})")
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

/// An address constraint of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Net {
    /// Any address. If the other side of the rule names a network, this means
    /// "any address of that IP version"; otherwise it covers both versions.
    Any,
    /// An IPv4 network (makes the rule IPv4-only).
    V4(Ipv4Cidr),
    /// An IPv6 network (makes the rule IPv6-only).
    V6(Ipv6Cidr),
}

impl Net {
    /// Strictly parses `"any"`, `"a.b.c.d/p"`, `"a.b.c.d"` (host `/32`),
    /// `"x::y/p"` or `"x::y"` (host `/128`).
    ///
    /// The prefix is decimal without sign or leading zeros (`"0"` allowed);
    /// addresses use the `core::net` parsers (no zone identifiers, no
    /// leading-zero IPv4 octets).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAddress`], [`Error::InvalidPrefix`] or
    /// [`Error::HostBitsSet`].
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text == "any" {
            return Ok(Self::Any);
        }
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr = addr_text.parse().map_err(|_| Error::InvalidAddress)?;
        match addr {
            IpAddr::V4(a) => match prefix_text {
                None => Ok(Self::V4(Ipv4Cidr::host(a))),
                Some(p) => Ok(Self::V4(Ipv4Cidr::new(a, parse_prefix(p, 32)?)?)),
            },
            IpAddr::V6(a) => match prefix_text {
                None => Ok(Self::V6(Ipv6Cidr::host(a))),
                Some(p) => Ok(Self::V6(Ipv6Cidr::new(a, parse_prefix(p, 128)?)?)),
            },
        }
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::V4(c) => fmt::Display::fmt(c, f),
            Self::V6(c) => fmt::Display::fmt(c, f),
        }
    }
}

/// Parses a decimal prefix (see [`decimal::parse_u16`]) of at most `max`.
fn parse_prefix(text: &str, max: u8) -> Result<u8, Error> {
    decimal::parse_u16(text)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v <= max)
        .ok_or(Error::InvalidPrefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn masks() {
        assert_eq!(mask_v4(0), 0);
        assert_eq!(mask_v4(1), 0x8000_0000);
        assert_eq!(mask_v4(31), 0xFFFF_FFFE);
        assert_eq!(mask_v4(32), 0xFFFF_FFFF);
        assert_eq!(mask_v6(0), 0);
        assert_eq!(mask_v6(1), 1u128 << 127);
        assert_eq!(mask_v6(127), u128::MAX - 1);
        assert_eq!(mask_v6(128), u128::MAX);
    }

    #[test]
    fn prefix_parse() {
        assert_eq!(parse_prefix("0", 32), Ok(0));
        assert_eq!(parse_prefix("32", 32), Ok(32));
        assert_eq!(parse_prefix("33", 32), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("128", 128), Ok(128));
        assert_eq!(parse_prefix("129", 128), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("256", 128), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("999", 128), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("", 32), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("08", 32), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("+8", 32), Err(Error::InvalidPrefix));
        assert_eq!(parse_prefix("1000", 128), Err(Error::InvalidPrefix));
    }

    #[test]
    fn v4_strict_and_masked() {
        assert_eq!(Ipv4Cidr::new(v4("192.0.2.1"), 24), Err(Error::HostBitsSet));
        assert_eq!(Ipv4Cidr::new(v4("192.0.2.0"), 33), Err(Error::InvalidPrefix));
        let c = Ipv4Cidr::new_masked(v4("192.0.2.1"), 24).unwrap();
        assert_eq!(c.network(), v4("192.0.2.0"));
        assert_eq!(c.prefix(), 24);
        // 0.0.0.0/0 accepts any; 1.0.0.0/0 has host bits.
        assert_eq!(Ipv4Cidr::new(v4("0.0.0.0"), 0), Ok(Ipv4Cidr::ANY));
        assert_eq!(Ipv4Cidr::new(v4("1.0.0.0"), 0), Err(Error::HostBitsSet));
    }

    #[test]
    fn v4_network_roundtrip() {
        let c = Ipv4Cidr::host(v4("203.0.113.77"));
        assert_eq!(c.network(), v4("203.0.113.77"));
    }

    #[test]
    fn v4_containment_boundaries() {
        assert!(Ipv4Cidr::ANY.contains(v4("0.0.0.0")));
        assert!(Ipv4Cidr::ANY.contains(v4("255.255.255.255")));
        // 128.0.0.0/1 is the upper half of the address space.
        let upper = Ipv4Cidr::new(v4("128.0.0.0"), 1).unwrap();
        assert!(!upper.contains(v4("127.255.255.255")));
        assert!(upper.contains(v4("128.0.0.0")));
        assert!(upper.contains(v4("255.255.255.255")));
        // 192.0.2.4/31 is exactly {.4, .5}.
        let pair = Ipv4Cidr::new(v4("192.0.2.4"), 31).unwrap();
        assert!(!pair.contains(v4("192.0.2.3")));
        assert!(pair.contains(v4("192.0.2.4")));
        assert!(pair.contains(v4("192.0.2.5")));
        assert!(!pair.contains(v4("192.0.2.6")));
        assert_eq!(Ipv4Cidr::new(v4("192.0.2.5"), 31), Err(Error::HostBitsSet));
        let host = Ipv4Cidr::new(v4("192.0.2.5"), 32).unwrap();
        assert_eq!(host, Ipv4Cidr::host(v4("192.0.2.5")));
        assert!(host.contains(v4("192.0.2.5")));
        assert!(!host.contains(v4("192.0.2.4")));
    }

    #[test]
    fn v6_containment_boundaries() {
        assert!(Ipv6Cidr::ANY.contains(v6("::")));
        assert!(Ipv6Cidr::ANY.contains(v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        let upper = Ipv6Cidr::new(v6("8000::"), 1).unwrap();
        assert!(!upper.contains(v6("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(upper.contains(v6("8000::")));
        // 2001:db8::4/127 is exactly {::4, ::5}.
        let pair = Ipv6Cidr::new(v6("2001:db8::4"), 127).unwrap();
        assert!(!pair.contains(v6("2001:db8::3")));
        assert!(pair.contains(v6("2001:db8::4")));
        assert!(pair.contains(v6("2001:db8::5")));
        assert!(!pair.contains(v6("2001:db8::6")));
        assert_eq!(Ipv6Cidr::new(v6("2001:db8::5"), 127), Err(Error::HostBitsSet));
        let host = Ipv6Cidr::new(v6("2001:db8::5"), 128).unwrap();
        assert_eq!(host, Ipv6Cidr::host(v6("2001:db8::5")));
        assert!(!host.contains(v6("2001:db8::4")));
        assert_eq!(Ipv6Cidr::new(v6("::1"), 0), Err(Error::HostBitsSet));
    }

    #[test]
    fn v6_strict_and_masked() {
        assert_eq!(Ipv6Cidr::new(v6("2001:db8::1"), 64), Err(Error::HostBitsSet));
        assert_eq!(Ipv6Cidr::new(v6("2001:db8::"), 129), Err(Error::InvalidPrefix));
        let c = Ipv6Cidr::new_masked(v6("2001:db8::1"), 32).unwrap();
        assert_eq!(c.network(), v6("2001:db8::"));
    }

    #[test]
    fn v4_relations() {
        let a = Ipv4Cidr::new(v4("192.0.2.0"), 24).unwrap();
        let b = Ipv4Cidr::new(v4("192.0.2.128"), 25).unwrap();
        let c = Ipv4Cidr::new(v4("198.51.100.0"), 24).unwrap();
        assert_eq!(a.relation(&a), Relation::Equal);
        assert_eq!(b.relation(&a), Relation::Subset);
        assert_eq!(a.relation(&b), Relation::Superset);
        assert_eq!(a.relation(&c), Relation::Disjoint);
        assert_eq!(Ipv4Cidr::ANY.relation(&a), Relation::Superset);
        // Same length, different network: disjoint.
        let d = Ipv4Cidr::new(v4("192.0.2.0"), 25).unwrap();
        assert_eq!(d.relation(&b), Relation::Disjoint);
    }

    #[test]
    fn v6_relations() {
        let a = Ipv6Cidr::new(v6("2001:db8::"), 32).unwrap();
        let b = Ipv6Cidr::host(v6("2001:db8::5"));
        assert_eq!(b.relation(&a), Relation::Subset);
        assert_eq!(Ipv6Cidr::ANY.relation(&Ipv6Cidr::ANY), Relation::Equal);
        let c = Ipv6Cidr::new(v6("2001:db9::"), 32).unwrap();
        assert_eq!(a.relation(&c), Relation::Disjoint);
    }

    #[test]
    fn net_parse() {
        assert_eq!(Net::parse("any"), Ok(Net::Any));
        assert_eq!(
            Net::parse("192.0.2.7"),
            Ok(Net::V4(Ipv4Cidr::host(v4("192.0.2.7"))))
        );
        assert_eq!(
            Net::parse("2001:db8::/32"),
            Ok(Net::V6(Ipv6Cidr::new(v6("2001:db8::"), 32).unwrap()))
        );
        assert_eq!(Net::parse("192.0.2.1/24"), Err(Error::HostBitsSet));
        assert_eq!(Net::parse("192.0.2.0/"), Err(Error::InvalidPrefix));
        assert_eq!(Net::parse("192.0.2.0/33"), Err(Error::InvalidPrefix));
        assert_eq!(Net::parse("192.0.2.0/24/1"), Err(Error::InvalidPrefix));
        assert_eq!(Net::parse("192.0.2/24"), Err(Error::InvalidAddress));
        assert_eq!(Net::parse("192.000.2.0/24"), Err(Error::InvalidAddress));
        assert_eq!(Net::parse("fe80::1%eth0"), Err(Error::InvalidAddress));
        assert_eq!(Net::parse("ANY"), Err(Error::InvalidAddress));
        assert_eq!(Net::parse(""), Err(Error::InvalidAddress));
    }

    #[test]
    fn display() {
        use std::string::ToString;
        assert_eq!(Net::parse("192.0.2.0/24").unwrap().to_string(), "192.0.2.0/24");
        assert_eq!(Net::parse("2001:db8::/32").unwrap().to_string(), "2001:db8::/32");
        assert_eq!(Net::Any.to_string(), "any");
    }
}
