//! 48-bit MAC address with redacting `Debug`.

use core::fmt;

/// A 6-octet MAC address in transmission order.
///
/// Addresses identify devices and are treated as personal data: `Debug`
/// prints only the first three octets and there is no `Display`. The full
/// value is available through [`MacAddr::octets`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    /// The broadcast address `ff:ff:ff:ff:ff:ff`.
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Wraps six octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// The six octets (full, unredacted address).
    #[must_use]
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// `true` for a group (multicast or broadcast) address: bit 0x01 of the
    /// first octet is set.
    #[must_use]
    pub const fn is_group(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// `true` for `ff:ff:ff:ff:ff:ff`.
    #[must_use]
    pub const fn is_broadcast(&self) -> bool {
        let [a, b, c, d, e, f] = self.0;
        a & b & c & d & e & f == 0xff
    }

    /// `true` for `00:00:00:00:00:00`.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        let [a, b, c, d, e, f] = self.0;
        a | b | c | d | e | f == 0
    }

    /// `true` if the address can belong to one sender: not a group address
    /// and not all zero.
    #[must_use]
    pub const fn is_valid_sender(&self) -> bool {
        !self.is_group() && !self.is_zero()
    }

    /// A printable form with the last three octets masked
    /// (`02:00:00:**:**:**`).
    #[must_use]
    pub const fn redacted(&self) -> RedactedMac {
        RedactedMac([self.0[0], self.0[1], self.0[2]])
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({})", self.redacted())
    }
}

/// Redacted MAC address: the first three octets followed by `**:**:**`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedactedMac([u8; 3]);

impl fmt::Display for RedactedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:**:**:**")
    }
}

impl fmt::Debug for RedactedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::MacAddr;
    use std::format;

    #[test]
    fn address_classes() {
        let unicast = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        assert!(!unicast.is_group());
        assert!(!unicast.is_broadcast());
        assert!(!unicast.is_zero());
        assert!(unicast.is_valid_sender());

        assert!(MacAddr::BROADCAST.is_group());
        assert!(MacAddr::BROADCAST.is_broadcast());
        assert!(!MacAddr::BROADCAST.is_valid_sender());

        let almost = MacAddr::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]);
        assert!(almost.is_group());
        assert!(!almost.is_broadcast());

        let zero = MacAddr::new([0; 6]);
        assert!(zero.is_zero());
        assert!(!zero.is_valid_sender());
        assert!(!MacAddr::new([0, 0, 0, 0, 0, 1]).is_zero());
    }

    #[test]
    fn output_hides_the_last_three_octets() {
        let mac = MacAddr::new([0x02, 0x00, 0x00, 0xab, 0xcd, 0xef]);
        assert_eq!(format!("{mac:?}"), "MacAddr(02:00:00:**:**:**)");
        assert_eq!(format!("{}", mac.redacted()), "02:00:00:**:**:**");
        assert_eq!(format!("{:?}", mac.redacted()), "02:00:00:**:**:**");
    }
}
