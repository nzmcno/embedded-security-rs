//! IP prefixes.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr};

/// IP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4
    V4,
    /// IPv6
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

/// Why a [`Prefix`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrefixError {
    /// More than 32 bits for IPv4 or 128 for IPv6.
    LengthOutOfRange,
    /// The netmask has a one after a zero.
    MaskNotContiguous,
}

impl fmt::Display for PrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LengthOutOfRange => "prefix length out of range",
            Self::MaskNotContiguous => "netmask is not contiguous",
        })
    }
}

impl core::error::Error for PrefixError {}

/// An address and a prefix length, one entry of `AllowedIPs`.
///
/// Host bits are cleared, as WireGuard does, but their presence is remembered and
/// reported. `Debug` does not show the address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    pub(crate) family: Family,
    /// The address, first bit highest. An IPv4 address fills the upper 32 bits.
    pub(crate) bits: u128,
    pub(crate) len: u8,
    pub(crate) had_host_bits: bool,
}

impl Prefix {
    /// Creates a prefix.
    ///
    /// # Errors
    ///
    /// [`PrefixError::LengthOutOfRange`].
    pub fn new(address: IpAddr, len: u8) -> Result<Self, PrefixError> {
        let (family, all_bits) = address_bits(address);
        let max = match family {
            Family::V4 => 32,
            Family::V6 => 128,
        };
        if len > max {
            return Err(PrefixError::LengthOutOfRange);
        }
        let bits = all_bits & mask(len);
        Ok(Self {
            family,
            bits,
            len,
            had_host_bits: bits != all_bits,
        })
    }

    /// Creates an IPv4 prefix from an address and a netmask such as
    /// 255.255.255.0.
    ///
    /// # Errors
    ///
    /// [`PrefixError::MaskNotContiguous`].
    pub fn from_netmask(address: Ipv4Addr, netmask: Ipv4Addr) -> Result<Self, PrefixError> {
        let netmask = u32::from(netmask);
        let len = netmask.leading_ones();
        if netmask.count_ones() != len {
            return Err(PrefixError::MaskNotContiguous);
        }
        // At most 32.
        Self::new(IpAddr::V4(address), len as u8)
    }

    /// A single address.
    pub(crate) fn host(address: IpAddr) -> Self {
        let (family, bits) = address_bits(address);
        Self {
            family,
            bits,
            len: match family {
                Family::V4 => 32,
                Family::V6 => 128,
            },
            had_host_bits: false,
        }
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prefix({}, /{})", self.family, self.len)
    }
}

/// The address in the form used by [`Prefix`].
pub(crate) fn address_bits(address: IpAddr) -> (Family, u128) {
    match address {
        IpAddr::V4(address) => (Family::V4, u128::from(u32::from(address)) << 96),
        IpAddr::V6(address) => (Family::V6, u128::from(address)),
    }
}

/// `len` ones followed by zeros. `len` is at most 128.
pub(crate) const fn mask(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len as u32)
    }
}

/// Part of the address space that prefixes cover, counted without overlap.
///
/// Prefixes must be added in ascending order of address, then length.
pub(crate) struct Coverage {
    /// Number of addresses covered, in the scale of 128-bit addresses.
    size: u128,
    /// The size reached 2^128, which `size` cannot hold.
    is_everything: bool,
    /// First address after the last counted prefix, or `None` at the end of the
    /// address space.
    next: Option<u128>,
}

impl Coverage {
    pub(crate) const fn new() -> Self {
        Self {
            size: 0,
            is_everything: false,
            next: Some(0),
        }
    }

    pub(crate) fn add(&mut self, bits: u128, len: u8) {
        // Prefixes are nested or disjoint: one that starts before `next` lies
        // inside a prefix that was counted already.
        let is_new = self.next.is_some_and(|next| bits >= next);
        if !is_new {
            return;
        }
        let Some(size) = block_size(len) else {
            self.is_everything = true;
            self.next = None;
            return;
        };
        match self.size.checked_add(size) {
            Some(sum) => self.size = sum,
            None => self.is_everything = true,
        }
        self.next = bits.checked_add(size);
    }

    /// `true` if at least a whole block of this length is covered.
    pub(crate) fn fills(&self, len: u8) -> bool {
        self.is_everything || block_size(len).is_some_and(|size| self.size >= size)
    }

    /// `true` if more than half a block of length `len` is covered. `len` is
    /// below 128.
    pub(crate) fn exceeds_half(&self, len: u8) -> bool {
        self.is_everything || block_size(len + 1).is_some_and(|half| self.size > half)
    }
}

/// Number of addresses in a prefix, `None` for 2^128.
const fn block_size(len: u8) -> Option<u128> {
    if len == 0 {
        None
    } else {
        Some(1 << (128 - len as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn prefix(address: &str, len: u8) -> Prefix {
        Prefix::new(address.parse().unwrap(), len).unwrap()
    }

    #[test]
    fn host_bits_are_cleared_and_remembered() {
        let with = prefix("10.0.0.2", 24);
        let without = prefix("10.0.0.0", 24);
        assert!(with.had_host_bits);
        assert!(!without.had_host_bits);
        assert_eq!(with.bits, without.bits);
        assert_eq!(with.bits, 0x0A00_0000 << 96);
        assert!(prefix("1.0.0.0", 0).had_host_bits);
        assert!(!prefix("10.0.0.2", 32).had_host_bits);
        assert!(!prefix("2001:db8::1", 128).had_host_bits);
        assert!(prefix("2001:db8::1", 127).had_host_bits);
    }

    #[test]
    fn lengths() {
        let refused = Err(PrefixError::LengthOutOfRange);
        let v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert!(Prefix::new(v4, 32).is_ok());
        assert_eq!(Prefix::new(v4, 33), refused);
        let v6: IpAddr = "::".parse().unwrap();
        assert!(Prefix::new(v6, 128).is_ok());
        assert_eq!(Prefix::new(v6, 129), refused);
    }

    #[test]
    fn netmasks() {
        let address = Ipv4Addr::new(192, 0, 2, 0);
        let of = |mask: [u8; 4]| Prefix::from_netmask(address, Ipv4Addr::from(mask));
        assert_eq!(of([255, 255, 255, 0]), Ok(prefix("192.0.2.0", 24)));
        assert_eq!(of([255, 255, 255, 255]), Ok(prefix("192.0.2.0", 32)));
        assert_eq!(of([0, 0, 0, 0]), Ok(prefix("192.0.2.0", 0)));
        assert_eq!(of([255, 0, 255, 0]), Err(PrefixError::MaskNotContiguous));
        assert_eq!(of([0, 0, 0, 255]), Err(PrefixError::MaskNotContiguous));
    }

    #[test]
    fn debug_hides_the_address() {
        assert_eq!(format!("{:?}", prefix("192.0.2.0", 24)), "Prefix(IPv4, /24)");
    }

    fn coverage(prefixes: &[(&str, u8)]) -> Coverage {
        let mut coverage = Coverage::new();
        for (address, len) in prefixes {
            let prefix = prefix(address, *len);
            coverage.add(prefix.bits, prefix.len);
        }
        coverage
    }

    #[test]
    fn coverage_of_halves_and_nested_prefixes() {
        assert!(coverage(&[("0.0.0.0", 0)]).fills(0));
        assert!(coverage(&[("0.0.0.0", 1), ("128.0.0.0", 1)]).fills(0));
        assert!(!coverage(&[("0.0.0.0", 1)]).fills(0));
        assert!(!coverage(&[("0.0.0.0", 1), ("128.0.0.0", 2)]).fills(0));
        // The nested prefixes count once.
        assert!(!coverage(&[("10.0.0.0", 25), ("10.0.0.0", 26), ("10.0.0.64", 26)]).fills(24));
        assert!(coverage(&[("10.0.0.0", 25), ("10.0.0.0", 26), ("10.0.0.128", 25)]).fills(24));
        // The end of the address space.
        let end = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        assert!(!coverage(&[("8000::", 1), (end, 128)]).fills(0));
        assert!(!coverage(&[]).fills(128));
    }

    #[test]
    fn half_is_not_more_than_half() {
        assert!(!coverage(&[("128.0.0.0", 1)]).exceeds_half(0));
        assert!(coverage(&[("0.0.0.0", 32), ("128.0.0.0", 1)]).exceeds_half(0));
        assert!(coverage(&[("::", 0)]).exceeds_half(0));
        assert!(!coverage(&[("2000::", 4)]).exceeds_half(3));
        assert!(coverage(&[("2000::", 4), ("3000::", 128)]).exceeds_half(3));
    }
}
