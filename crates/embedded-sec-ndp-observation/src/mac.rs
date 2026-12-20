//! IEEE 802 MAC address value type (duplicated from the ARP package on
//! purpose: packages in this repository stay independently splittable).

use core::fmt;

/// IEEE 802 48-bit MAC address.
///
/// `Debug` and `Display` print the full address, consistent with
/// `embedded-sec-arp-observation`; redact identifiers before export.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// `ff:ff:ff:ff:ff:ff`.
    pub const BROADCAST: Self = Self([0xFF; 6]);
    /// `00:00:00:00:00:00`.
    pub const ZERO: Self = Self([0; 6]);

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

    /// Group address: I/G bit (least significant bit of the first octet) set.
    /// Includes broadcast.
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    /// All-zero address.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        let [a, b, c, d, e, f] = self.0;
        a == 0 && b == 0 && c == 0 && d == 0 && e == 0 && f == 0
    }

    /// U/L bit (second least significant bit of the first octet) set.
    #[must_use]
    pub const fn is_locally_administered(self) -> bool {
        (self.0[0] & 0x02) != 0
    }

    /// Individual (not group) and not all-zero: usable as a neighbour's
    /// link-layer address.
    #[must_use]
    pub const fn is_valid_unicast(self) -> bool {
        !self.is_multicast() && !self.is_zero()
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

#[cfg(test)]
mod tests {
    use super::MacAddr;
    use std::format;

    #[test]
    fn address_classes() {
        assert!(MacAddr::BROADCAST.is_multicast());
        assert!(!MacAddr::BROADCAST.is_valid_unicast());
        assert!(MacAddr::ZERO.is_zero());
        assert!(!MacAddr::ZERO.is_valid_unicast());
        // 33:33:00:00:00:01 is the IPv6 all-nodes multicast MAC (RFC 2464 §7).
        let v6_mcast = MacAddr([0x33, 0x33, 0, 0, 0, 0x01]);
        assert!(v6_mcast.is_multicast());
        assert!(!v6_mcast.is_valid_unicast());
        let local = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
        assert!(local.is_valid_unicast());
        assert!(local.is_locally_administered());
    }

    #[test]
    fn formatting() {
        let m = MacAddr([0x02, 0xAB, 0, 0, 0, 0x01]);
        assert_eq!(format!("{m}"), "02:ab:00:00:00:01");
        assert_eq!(format!("{m:?}"), "MacAddr(02:ab:00:00:00:01)");
        assert_eq!(m.octets(), [0x02, 0xAB, 0, 0, 0, 0x01]);
        assert_eq!(MacAddr::new(m.octets()), m);
    }
}
