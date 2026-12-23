//! Addresses and interface names.

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str;

/// IP version of a ruleset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// `iptables-save`.
    V4,
    /// `ip6tables-save`.
    V6,
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        })
    }
}

impl Family {
    const fn all_ones(self) -> u128 {
        match self {
            Self::V4 => u32::MAX as u128,
            Self::V6 => u128::MAX,
        }
    }

    const fn width(self) -> u32 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
}

/// An address with a mask, which need not be a prefix. IPv4 uses the low 32 bits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Net {
    address: u128,
    mask: u128,
}

impl Net {
    /// Reads `address`, `address/length` or `address/mask`. Host names, lists and
    /// addresses of the other family give `None`.
    pub(crate) fn parse(text: &[u8], family: Family) -> Option<Self> {
        let text = str::from_utf8(text).ok()?;
        let (address, mask) = match text.split_once('/') {
            Some((address, mask)) => (address, Some(mask)),
            None => (text, None),
        };
        let mask = match mask {
            None => family.all_ones(),
            Some(length) if !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit()) => {
                let length: u32 = length.parse().ok()?;
                if length > family.width() {
                    return None;
                }
                let all = family.all_ones();
                all & !all.checked_shr(length).unwrap_or(0)
            }
            Some(mask) => parse_address(mask, family)?,
        };
        let address = parse_address(address, family)? & mask;
        Some(Self { address, mask })
    }

    pub(crate) const fn address(&self) -> u128 {
        self.address
    }

    pub(crate) const fn is_any(&self) -> bool {
        self.mask == 0
    }

    pub(crate) const fn contains(&self, address: u128) -> bool {
        (address ^ self.address) & self.mask == 0
    }

    pub(crate) const fn covers(&self, other: &Self) -> bool {
        self.mask & other.mask == self.mask && self.contains(other.address)
    }

    pub(crate) const fn is_disjoint(&self, other: &Self) -> bool {
        (self.address ^ other.address) & self.mask & other.mask != 0
    }
}

fn parse_address(text: &str, family: Family) -> Option<u128> {
    match family {
        Family::V4 => {
            let address: Ipv4Addr = text.parse().ok()?;
            Some(u128::from(u32::from(address)))
        }
        Family::V6 => {
            let address: Ipv6Addr = text.parse().ok()?;
            Some(u128::from(address))
        }
    }
}

/// What a destination address stands for. Bits, because rules list several.
pub(crate) mod kind {
    pub(crate) const LOCAL: u8 = 1;
    pub(crate) const BROADCAST: u8 = 2;
    pub(crate) const MULTICAST: u8 = 4;
    /// A type that this crate knows by name but cannot decide.
    pub(crate) const OTHER: u8 = 8;
}

/// Kind of an address that a packet to this machine is sent to.
pub(crate) const fn destination_kind(address: u128, family: Family) -> u8 {
    match family {
        Family::V4 if address == u32::MAX as u128 => kind::BROADCAST,
        Family::V4 if address >> 28 == 0xE => kind::MULTICAST,
        Family::V6 if address >> 120 == 0xFF => kind::MULTICAST,
        _ => kind::LOCAL,
    }
}

/// `true` for an address that a machine on another network can send to.
pub(crate) const fn is_reachable_host(address: u128, family: Family) -> bool {
    let loopback = match family {
        Family::V4 => address >> 24 == 127,
        Family::V6 => address == 1,
    };
    !loopback && destination_kind(address, family) == kind::LOCAL
}

/// Interface name in a rule. With `open`, written as a trailing `+`, it stands for
/// all names that begin like this.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pattern<'a> {
    name: &'a [u8],
    open: bool,
}

impl<'a> Pattern<'a> {
    pub(crate) fn parse(text: &'a [u8]) -> Option<Self> {
        match text.strip_suffix(b"+") {
            Some(name) => Some(Self { name, open: true }),
            None if text.is_empty() => None,
            None => Some(Self {
                name: text,
                open: false,
            }),
        }
    }

    pub(crate) const fn is_any(&self) -> bool {
        self.open && self.name.is_empty()
    }

    pub(crate) fn is_loopback(&self) -> bool {
        !self.open && self.name == b"lo"
    }

    pub(crate) fn covers(&self, other: &Self) -> bool {
        if self.open {
            other.name.starts_with(self.name)
        } else {
            !other.open && self.name == other.name
        }
    }

    pub(crate) fn is_disjoint(&self, other: &Self) -> bool {
        !match (self.open, other.open) {
            (false, false) => self.name == other.name,
            (true, false) => other.name.starts_with(self.name),
            (false, true) => self.name.starts_with(other.name),
            (true, true) => {
                other.name.starts_with(self.name) || self.name.starts_with(other.name)
            }
        }
    }

    pub(crate) fn matches(&self, interface: &Interface<'_>) -> bool {
        match *interface {
            Interface::Unnamed => self.is_any(),
            Interface::Named(name) if self.open => name.starts_with(self.name),
            Interface::Named(name) => name == self.name,
            Interface::Like(start) => self.open && start.starts_with(self.name),
        }
    }
}

/// An interface that a packet uses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Interface<'a> {
    /// One that no rule names.
    Unnamed,
    /// The one with this name.
    Named(&'a [u8]),
    /// One that begins like this and is not named otherwise.
    Like(&'a [u8]),
}

impl<'a> Interface<'a> {
    pub(crate) const fn of(pattern: &Pattern<'a>) -> Self {
        if pattern.open {
            Self::Like(pattern.name)
        } else {
            Self::Named(pattern.name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(text: &str) -> Net {
        Net::parse(text.as_bytes(), Family::V4).unwrap()
    }

    fn address(text: &str) -> u128 {
        v4(text).address()
    }

    #[test]
    fn masks() {
        assert!(v4("10.0.0.0/8") == v4("10.1.2.3/255.0.0.0"));
        assert!(v4("0.0.0.0/0").is_any());
        assert!(v4("10.0.0.1") == v4("10.0.0.1/32"));
        assert!(v4("10.0.0.0/8").contains(address("10.255.0.1")));
        assert!(!v4("10.0.0.0/8").contains(address("11.0.0.1")));
        // Not a prefix: the third byte does not matter.
        let gap = v4("10.0.0.5/255.255.0.255");
        assert!(gap.contains(address("10.0.77.5")));
        assert!(!gap.contains(address("10.0.77.6")));
        let global = Net::parse(b"2000::/3", Family::V6).unwrap();
        assert!(global.contains(0x2a01 << 112));
        assert!(!global.contains(0xfe80 << 112));
        assert!(Net::parse(b"2001:db8::1", Family::V6).unwrap().contains(
            Net::parse(b"2001:db8::1/128", Family::V6).unwrap().address()
        ));
    }

    #[test]
    fn unreadable_addresses() {
        for text in [
            "", "/", "/8", "10.0.0.0/", "10.0.0.0/33", "10.0.0.0/+8", "10.0.0.0/-1", "10.0.0",
            "gateway", "10.0.0.1,10.0.0.2", "::1", "10.0.0.0/ffff::", "10.0.0.0/8/8",
            "10.0.0.0/99999999999",
        ] {
            assert!(Net::parse(text.as_bytes(), Family::V4).is_none(), "{text}");
        }
        assert!(Net::parse(b"10.0.0.1", Family::V6).is_none());
        assert!(Net::parse(b"::/129", Family::V6).is_none());
        assert!(Net::parse(b"\xFF", Family::V4).is_none());
    }

    #[test]
    fn relations() {
        let (wide, narrow, other) = (v4("10.0.0.0/8"), v4("10.1.0.0/16"), v4("11.0.0.0/8"));
        assert!(wide.covers(&narrow) && !narrow.covers(&wide));
        assert!(wide.covers(&wide));
        assert!(wide.is_disjoint(&other) && !wide.is_disjoint(&narrow));
    }

    #[test]
    fn kinds() {
        let of = |text| destination_kind(address(text), Family::V4);
        assert_eq!(of("192.0.2.1"), kind::LOCAL);
        assert_eq!(of("224.0.0.251"), kind::MULTICAST);
        assert_eq!(of("239.255.255.250"), kind::MULTICAST);
        assert_eq!(of("240.0.0.1"), kind::LOCAL);
        assert_eq!(of("255.255.255.255"), kind::BROADCAST);
        assert!(!is_reachable_host(address("127.0.0.1"), Family::V4));
        assert!(is_reachable_host(address("192.0.2.1"), Family::V4));
        assert!(!is_reachable_host(1, Family::V6));
        assert!(!is_reachable_host(0xFF02 << 112, Family::V6));
    }

    #[test]
    fn interface_patterns() {
        let pattern = |text: &'static str| Pattern::parse(text.as_bytes()).unwrap();
        assert!(Pattern::parse(b"").is_none());
        assert!(pattern("+").is_any());
        assert!(pattern("lo").is_loopback() && !pattern("lo+").is_loopback());
        let (eth, eth0) = (pattern("eth+"), pattern("eth0"));
        assert!(eth.covers(&eth0) && !eth0.covers(&eth));
        assert!(!eth.is_disjoint(&eth0) && eth.is_disjoint(&pattern("br0")));
        assert!(eth0.is_disjoint(&pattern("eth1")) && !pattern("e+").is_disjoint(&eth));
        assert!(eth.matches(&Interface::Named(b"eth7")));
        assert!(eth.matches(&Interface::Like(b"eth")) && !eth0.matches(&Interface::Like(b"eth")));
        assert!(!eth.matches(&Interface::Unnamed) && pattern("+").matches(&Interface::Unnamed));
        assert!(Interface::of(&eth0) == Interface::Named(b"eth0"));
    }
}
