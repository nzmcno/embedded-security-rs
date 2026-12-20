//! 48-bit MAC address newtype with redacting `Debug`.
//!
//! Bit layout per IEEE Std 802-2014, clause 8 (paraphrased): in the first
//! octet as transmitted/printed, bit 0x01 is the Individual/Group (I/G) bit
//! and bit 0x02 is the Universal/Local (U/L) bit.

use core::fmt;

/// A 6-octet IEEE 802 MAC address in transmission order.
///
/// MAC addresses (including BSSIDs) are identifiers and are treated as
/// personal data: `Debug` prints only the first three octets and there is no
/// `Display`. The full value is available through [`MacAddr::octets`] for an
/// operator who is entitled to it; [`MacAddr::redacted`] gives a printable,
/// redacted form.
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

    /// Copies an address from a slice; `None` unless `bytes.len() == 6`.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; 6]>::try_from(bytes).ok().map(Self)
    }

    /// The six octets (full, unredacted identifier).
    #[must_use]
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// `true` when the Individual/Group bit (0x01 of the first octet) is set:
    /// a group (multicast or broadcast) address.
    #[must_use]
    pub const fn is_group(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// `true` for `ff:ff:ff:ff:ff:ff`.
    #[must_use]
    pub const fn is_broadcast(&self) -> bool {
        let o = self.0;
        o[0] == 0xff && o[1] == 0xff && o[2] == 0xff && o[3] == 0xff && o[4] == 0xff && o[5] == 0xff
    }

    /// `true` when the Universal/Local bit (0x02 of the first octet) is set.
    /// Randomized addresses set it, but a set bit alone does not prove
    /// randomization.
    #[must_use]
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// A printable form that keeps the first three octets and masks the rest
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
    use super::*;
    use std::format;

    #[test]
    fn from_slice_requires_six_octets() {
        assert_eq!(MacAddr::from_slice(&[]), None);
        assert_eq!(MacAddr::from_slice(&[2, 0, 0, 0, 0]), None);
        assert_eq!(MacAddr::from_slice(&[2, 0, 0, 0, 0, 1, 9]), None);
        assert_eq!(
            MacAddr::from_slice(&[2, 0, 0, 0, 0, 1]),
            Some(MacAddr::new([2, 0, 0, 0, 0, 1]))
        );
    }

    #[test]
    fn address_bits() {
        let la = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        assert!(la.is_locally_administered());
        assert!(!la.is_group());
        assert!(!la.is_broadcast());
        assert!(MacAddr::BROADCAST.is_group());
        assert!(MacAddr::BROADCAST.is_broadcast());
        let multicast = MacAddr::new([0x03, 0, 0, 0, 0, 1]);
        assert!(multicast.is_group());
        assert!(!multicast.is_broadcast());
        let almost = MacAddr::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]);
        assert!(!almost.is_broadcast());
    }

    #[test]
    fn debug_and_redacted_hide_low_octets() {
        let m = MacAddr::new([0x02, 0x00, 0x00, 0xab, 0xcd, 0xef]);
        assert_eq!(format!("{m:?}"), "MacAddr(02:00:00:**:**:**)");
        assert_eq!(format!("{}", m.redacted()), "02:00:00:**:**:**");
        assert_eq!(format!("{:?}", m.redacted()), "02:00:00:**:**:**");
        assert!(!format!("{m:?}").contains("ab"));
    }

    #[test]
    fn ordering_is_lexicographic() {
        assert!(MacAddr::new([2, 0, 0, 0, 0, 1]) < MacAddr::new([2, 0, 0, 0, 0, 2]));
        assert!(MacAddr::new([2, 0, 0, 0, 1, 0]) > MacAddr::new([2, 0, 0, 0, 0, 0xff]));
    }
}
