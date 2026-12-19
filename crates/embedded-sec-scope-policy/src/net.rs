//! IPv4/IPv6 CIDR ranges (RFC 4632, RFC 4291 section 2.3).

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::ScopeError;

const fn mask_v4(prefix: u8) -> u32 {
    // Caller guarantees prefix <= 32; the shift amount is then 0..=31.
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

const fn mask_v6(prefix: u8) -> u128 {
    // Caller guarantees prefix <= 128; the shift amount is then 0..=127.
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// Parses a decimal prefix length: 1..=3 ASCII digits, no sign, no leading
/// zero (except `"0"` itself), at most `max`.
pub(crate) fn parse_prefix(text: &str, max: u8) -> Result<u8, ScopeError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return Err(ScopeError::InvalidPrefix);
    }
    if bytes.len() > 1 && bytes.first() == Some(&b'0') {
        return Err(ScopeError::InvalidPrefix);
    }
    let mut value: u16 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ScopeError::InvalidPrefix);
        }
        // At most 3 digits: value <= 999, no overflow.
        value = value * 10 + u16::from(b - b'0');
    }
    let value = u8::try_from(value).map_err(|_| ScopeError::InvalidPrefix)?;
    if value > max {
        return Err(ScopeError::InvalidPrefix);
    }
    Ok(value)
}

/// Splits `"addr/prefix"`; the prefix is mandatory.
pub(crate) fn split_prefixed(text: &str, max: u8) -> Result<(&str, u8), ScopeError> {
    let (addr, prefix) = text.split_once('/').ok_or(ScopeError::InvalidPrefix)?;
    Ok((addr, parse_prefix(prefix, max)?))
}

/// An IPv4 network (address + prefix length 0..=32).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    /// Strict constructor: host bits below the prefix must be zero.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidPrefix`] for `prefix > 32`,
    /// [`ScopeError::HostBitsSet`] for a non-canonical network address.
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, ScopeError> {
        if prefix > 32 {
            return Err(ScopeError::InvalidPrefix);
        }
        let bits = u32::from_be_bytes(addr.octets());
        if bits & !mask_v4(prefix) != 0 {
            return Err(ScopeError::HostBitsSet);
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
    /// [`ScopeError::InvalidPrefix`] for `prefix > 32`.
    pub const fn new_masked(addr: Ipv4Addr, prefix: u8) -> Result<Self, ScopeError> {
        if prefix > 32 {
            return Err(ScopeError::InvalidPrefix);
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

    /// Strictly parses `"a.b.c.d/p"`. The prefix is mandatory; the address
    /// uses the `core::net` dotted-quad parser (which rejects leading zeros
    /// in octets); host bits must be zero.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidPrefix`], [`ScopeError::InvalidAddress`] or
    /// [`ScopeError::HostBitsSet`].
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        let (addr, prefix) = split_prefixed(text, 32)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| ScopeError::InvalidAddress)?;
        Self::new(addr, prefix)
    }

    /// `true` if `addr` is inside this network.
    #[must_use]
    pub const fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from_be_bytes(addr.octets()) & mask_v4(self.prefix) == self.network
    }

    /// Network address.
    #[must_use]
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    /// Prefix length.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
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

/// An IPv6 network (address + prefix length 0..=128).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    network: u128,
    prefix: u8,
}

impl Ipv6Cidr {
    /// Strict constructor: host bits below the prefix must be zero.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidPrefix`] for `prefix > 128`,
    /// [`ScopeError::HostBitsSet`] for a non-canonical network address.
    pub const fn new(addr: Ipv6Addr, prefix: u8) -> Result<Self, ScopeError> {
        if prefix > 128 {
            return Err(ScopeError::InvalidPrefix);
        }
        let bits = u128::from_be_bytes(addr.octets());
        if bits & !mask_v6(prefix) != 0 {
            return Err(ScopeError::HostBitsSet);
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
    /// [`ScopeError::InvalidPrefix`] for `prefix > 128`.
    pub const fn new_masked(addr: Ipv6Addr, prefix: u8) -> Result<Self, ScopeError> {
        if prefix > 128 {
            return Err(ScopeError::InvalidPrefix);
        }
        Ok(Self {
            network: u128::from_be_bytes(addr.octets()) & mask_v6(prefix),
            prefix,
        })
    }

    /// A single host (`/128`).
    #[must_use]
    pub const fn host(addr: Ipv6Addr) -> Self {
        Self {
            network: u128::from_be_bytes(addr.octets()),
            prefix: 128,
        }
    }

    /// Strictly parses `"addr/p"` (prefix mandatory, `core::net` address
    /// syntax, no zone identifiers, host bits zero).
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidPrefix`], [`ScopeError::InvalidAddress`] or
    /// [`ScopeError::HostBitsSet`].
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        let (addr, prefix) = split_prefixed(text, 128)?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| ScopeError::InvalidAddress)?;
        Self::new(addr, prefix)
    }

    /// `true` if `addr` is inside this network.
    #[must_use]
    pub const fn contains(&self, addr: Ipv6Addr) -> bool {
        u128::from_be_bytes(addr.octets()) & mask_v6(self.prefix) == self.network
    }

    /// Network address.
    #[must_use]
    pub fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.network)
    }

    /// Prefix length.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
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
        assert_eq!(mask_v4(24), 0xFFFF_FF00);
        assert_eq!(mask_v4(31), 0xFFFF_FFFE);
        assert_eq!(mask_v4(32), u32::MAX);
        assert_eq!(mask_v6(0), 0);
        assert_eq!(mask_v6(1), 1u128 << 127);
        assert_eq!(mask_v6(127), u128::MAX - 1);
        assert_eq!(mask_v6(128), u128::MAX);
    }

    #[test]
    fn v4_prefix_zero_matches_everything() {
        let all = Ipv4Cidr::parse("0.0.0.0/0").unwrap();
        for a in ["0.0.0.0", "255.255.255.255", "192.0.2.1", "10.0.0.1"] {
            assert!(all.contains(v4(a)));
        }
        assert_eq!(Ipv4Cidr::parse("10.0.0.0/0"), Err(ScopeError::HostBitsSet));
        assert_eq!(Ipv4Cidr::new_masked(v4("10.0.0.0"), 0).unwrap(), all);
    }

    #[test]
    fn v4_edges() {
        let host = Ipv4Cidr::parse("192.0.2.7/32").unwrap();
        assert!(host.contains(v4("192.0.2.7")));
        assert!(!host.contains(v4("192.0.2.6")));
        assert!(!host.contains(v4("192.0.2.8")));
        assert_eq!(host, Ipv4Cidr::host(v4("192.0.2.7")));

        let pair = Ipv4Cidr::parse("192.0.2.6/31").unwrap();
        assert!(pair.contains(v4("192.0.2.6")));
        assert!(pair.contains(v4("192.0.2.7")));
        assert!(!pair.contains(v4("192.0.2.8")));
        assert!(!pair.contains(v4("192.0.2.5")));

        let half = Ipv4Cidr::parse("128.0.0.0/1").unwrap();
        assert!(half.contains(v4("128.0.0.0")));
        assert!(half.contains(v4("255.255.255.255")));
        assert!(!half.contains(v4("127.255.255.255")));

        let net = Ipv4Cidr::parse("192.0.2.0/24").unwrap();
        assert!(net.contains(v4("192.0.2.0")));
        assert!(net.contains(v4("192.0.2.255")));
        assert!(!net.contains(v4("192.0.3.0")));
        assert!(!net.contains(v4("192.0.1.255")));
        assert_eq!(std::format!("{net}"), "192.0.2.0/24");
    }

    #[test]
    fn v4_host_bits_and_prefix_range() {
        assert_eq!(Ipv4Cidr::parse("192.0.2.1/24"), Err(ScopeError::HostBitsSet));
        assert_eq!(
            Ipv4Cidr::new_masked(v4("192.0.2.1"), 24).unwrap(),
            Ipv4Cidr::parse("192.0.2.0/24").unwrap()
        );
        assert_eq!(Ipv4Cidr::new(v4("0.0.0.0"), 33), Err(ScopeError::InvalidPrefix));
        assert_eq!(
            Ipv4Cidr::new_masked(v4("0.0.0.0"), 33),
            Err(ScopeError::InvalidPrefix)
        );
        assert_eq!(Ipv4Cidr::parse("0.0.0.0/33"), Err(ScopeError::InvalidPrefix));
    }

    #[test]
    fn v4_parse_ambiguities_fail_closed() {
        for bad in [
            "192.0.2.0",      // missing prefix
            "192.0.2.0/",     // empty prefix
            "192.0.2.0/08",   // leading zero
            "192.0.2.0/+8",   // sign
            "192.0.2.0/-8",   // sign
            "192.0.2.0/8/8",  // extra slash
            "192.0.2.0/ 8",   // whitespace
            "192.0.2.0/1000", // too many digits
            "192.0.2.0/256",  // > 32
        ] {
            assert_eq!(Ipv4Cidr::parse(bad), Err(ScopeError::InvalidPrefix), "{bad}");
        }
        for bad in [
            " 192.0.2.0/24",
            "192.0.2/24",
            "192.0.2.0.0/24",
            "192.000.2.0/24",
            "0x0a.0.0.0/8",
            "/24",
            "::/0",
        ] {
            assert_eq!(Ipv4Cidr::parse(bad), Err(ScopeError::InvalidAddress), "{bad}");
        }
    }

    #[test]
    fn v6_edges() {
        let all = Ipv6Cidr::parse("::/0").unwrap();
        assert!(all.contains(v6("::")));
        assert!(all.contains(v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));

        let doc = Ipv6Cidr::parse("2001:db8::/32").unwrap();
        assert!(doc.contains(v6("2001:db8::1")));
        assert!(doc.contains(v6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(!doc.contains(v6("2001:db9::")));
        assert!(!doc.contains(v6("2001:db7:ffff::")));

        let host = Ipv6Cidr::parse("2001:db8::1/128").unwrap();
        assert!(host.contains(v6("2001:db8::1")));
        assert!(!host.contains(v6("2001:db8::2")));
        assert_eq!(host, Ipv6Cidr::host(v6("2001:db8::1")));

        let pair = Ipv6Cidr::parse("2001:db8::/127").unwrap();
        assert!(pair.contains(v6("2001:db8::1")));
        assert!(!pair.contains(v6("2001:db8::2")));

        assert_eq!(Ipv6Cidr::parse("2001:db8::1/64"), Err(ScopeError::HostBitsSet));
        assert_eq!(Ipv6Cidr::parse("2001:db8::/129"), Err(ScopeError::InvalidPrefix));
        assert_eq!(Ipv6Cidr::parse("2001:db8::"), Err(ScopeError::InvalidPrefix));
        assert_eq!(
            Ipv6Cidr::parse("2001:db8::%1/64"),
            Err(ScopeError::InvalidAddress)
        );
        assert_eq!(Ipv6Cidr::parse("192.0.2.0/24"), Err(ScopeError::InvalidAddress));
        assert_eq!(
            Ipv6Cidr::new_masked(v6("2001:db8::1"), 64).unwrap(),
            Ipv6Cidr::parse("2001:db8::/64").unwrap()
        );
        assert_eq!(std::format!("{doc}"), "2001:db8::/32");
    }

    #[test]
    fn prefix_parser() {
        assert_eq!(parse_prefix("0", 32), Ok(0));
        assert_eq!(parse_prefix("32", 32), Ok(32));
        assert_eq!(parse_prefix("33", 32), Err(ScopeError::InvalidPrefix));
        assert_eq!(parse_prefix("128", 128), Ok(128));
        assert_eq!(parse_prefix("00", 32), Err(ScopeError::InvalidPrefix));
        assert_eq!(parse_prefix("", 32), Err(ScopeError::InvalidPrefix));
        assert_eq!(parse_prefix("999", 128), Err(ScopeError::InvalidPrefix));
        assert_eq!(parse_prefix("1a", 32), Err(ScopeError::InvalidPrefix));
    }
}
