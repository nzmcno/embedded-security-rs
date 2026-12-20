//! IPv6 address classification helpers (RFC 4291) and a prefix value type.
//!
//! Implemented locally because `Ipv6Addr::is_unicast_link_local` is only
//! stable since Rust 1.84 (MSRV here is 1.81).

use core::fmt;
use core::net::Ipv6Addr;

/// `::` (RFC 4291 §2.5.2).
#[must_use]
pub fn is_unspecified(addr: &Ipv6Addr) -> bool {
    *addr == Ipv6Addr::UNSPECIFIED
}

/// Multicast, `ff00::/8` (RFC 4291 §2.7).
#[must_use]
pub fn is_multicast(addr: &Ipv6Addr) -> bool {
    addr.octets()[0] == 0xFF
}

/// Link-local unicast, `fe80::/10` (RFC 4291 §2.5.6).
#[must_use]
pub fn is_link_local_unicast(addr: &Ipv6Addr) -> bool {
    let o = addr.octets();
    o[0] == 0xFE && (o[1] & 0xC0) == 0x80
}

/// Solicited-node multicast, `ff02::1:ff00:0/104` (RFC 4291 §2.7.1).
#[must_use]
pub fn is_solicited_node_multicast(addr: &Ipv6Addr) -> bool {
    const HEAD: [u8; 13] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xFF];
    addr.octets().first_chunk::<13>() == Some(&HEAD)
}

/// Solicited-node multicast address of `addr` (RFC 4291 §2.7.1): the low 24
/// bits of `addr` appended to `ff02::1:ff00:0/104`.
#[must_use]
pub fn solicited_node_of(addr: &Ipv6Addr) -> Ipv6Addr {
    let low = u128::from(*addr) & 0x00FF_FFFF;
    Ipv6Addr::from(0xFF02_0000_0000_0000_0000_0001_FF00_0000_u128 | low)
}

fn mask(addr: Ipv6Addr, len: u8) -> Ipv6Addr {
    let shift = 128_u32.saturating_sub(u32::from(len));
    let m = u128::MAX.checked_shl(shift).unwrap_or(0);
    Ipv6Addr::from(u128::from(addr) & m)
}

/// An IPv6 prefix; bits after the prefix length are always zero (they are
/// "reserved, ignored by the receiver" in RFC 4861 §4.6.2 and RFC 4191 §2.3).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv6Prefix {
    addr: Ipv6Addr,
    len: u8,
}

impl Ipv6Prefix {
    /// Creates a prefix, clearing bits after `len`. `None` if `len > 128`.
    #[must_use]
    pub fn new(addr: Ipv6Addr, len: u8) -> Option<Self> {
        if len > 128 {
            return None;
        }
        Some(Self {
            addr: mask(addr, len),
            len,
        })
    }

    /// Network address (bits after the prefix length are zero).
    #[must_use]
    pub const fn address(&self) -> Ipv6Addr {
        self.addr
    }

    /// Prefix length in bits (0..=128).
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Returns `true` if `addr` lies inside this prefix.
    #[must_use]
    pub fn contains(&self, addr: &Ipv6Addr) -> bool {
        mask(*addr, self.len) == self.addr
    }

    /// Returns `true` if this prefix lies inside `fe80::/10` (link-local).
    #[must_use]
    pub fn is_link_local(&self) -> bool {
        self.len >= 10 && is_link_local_unicast(&self.addr)
    }
}

impl fmt::Display for Ipv6Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl fmt::Debug for Ipv6Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ipv6Prefix({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const DOC: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 0, 1, 0, 0, 0, 0x42);

    #[test]
    fn classification() {
        assert!(is_unspecified(&Ipv6Addr::UNSPECIFIED));
        assert!(!is_unspecified(&DOC));
        assert!(is_multicast(&Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1)));
        assert!(!is_multicast(&DOC));
        assert!(is_link_local_unicast(&Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1)));
        // fe80::/10 includes febf::, excludes fec0:: (old site-local).
        assert!(is_link_local_unicast(&Ipv6Addr::new(0xFEBF, 0, 0, 0, 0, 0, 0, 1)));
        assert!(!is_link_local_unicast(&Ipv6Addr::new(0xFEC0, 0, 0, 0, 0, 0, 0, 1)));
        assert!(!is_link_local_unicast(&DOC));
    }

    #[test]
    fn solicited_node() {
        // 2001:db8:0:1::42 -> low 24 bits 00:00:42 -> ff02::1:ff00:42
        let sn = solicited_node_of(&DOC);
        assert_eq!(sn, Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 1, 0xFF00, 0x0042));
        assert!(is_solicited_node_multicast(&sn));
        assert!(!is_solicited_node_multicast(&Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1)));
        assert!(!is_solicited_node_multicast(&DOC));
    }

    #[test]
    fn prefixes() {
        let p = Ipv6Prefix::new(DOC, 64).unwrap_or_else(|| unreachable!());
        assert_eq!(p.address(), Ipv6Addr::new(0x2001, 0xDB8, 0, 1, 0, 0, 0, 0));
        assert_eq!(p.prefix_len(), 64);
        assert!(p.contains(&DOC));
        assert!(!p.contains(&Ipv6Addr::new(0x2001, 0xDB8, 0, 2, 0, 0, 0, 1)));
        assert_eq!(format!("{p}"), "2001:db8:0:1::/64");
        assert!(Ipv6Prefix::new(DOC, 129).is_none());
        let all = Ipv6Prefix::new(DOC, 0).unwrap_or_else(|| unreachable!());
        assert_eq!(all.address(), Ipv6Addr::UNSPECIFIED);
        assert!(all.contains(&DOC));
        let host = Ipv6Prefix::new(DOC, 128).unwrap_or_else(|| unreachable!());
        assert_eq!(host.address(), DOC);
        let ll = Ipv6Prefix::new(Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0), 64)
            .unwrap_or_else(|| unreachable!());
        assert!(ll.is_link_local());
        assert!(!p.is_link_local());
    }
}
