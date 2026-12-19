//! Link-layer header types and the pcap LinkType/additional-information field.
//!
//! Numeric values follow the tcpdump.org LINKTYPE registry
//! (<https://www.tcpdump.org/linktypes.html>, checked 2026-12-19). The 32-bit
//! field layout follows draft-ietf-opsawg-pcap §4 (paraphrased): the link type
//! is in the low 16 bits, bits 16..=25 and bit 27 are reserved (must be zero),
//! bit 26 says whether an FCS length is present, and bits 28..=31 hold the FCS
//! length in 16-bit words.

use core::hash::{Hash, Hasher};

use crate::Error;

/// Link-layer header type of the records in a capture.
///
/// Values not listed map to [`LinkType::Other`]; no value is rejected.
///
/// # Equality is by registry value
///
/// [`LinkType::from_u16`] (and `From<u16>`) always returns the named variant
/// for a listed value, so decoded values are canonical. `Other` can still be
/// built by hand with a listed value (e.g. `LinkType::Other(1)`); because it
/// encodes exactly like the named variant, `PartialEq`, `Eq` and `Hash`
/// compare the registry value ([`LinkType::to_u16`]):
/// `LinkType::Other(1) == LinkType::Ethernet`. `match` patterns remain
/// structural, so call [`LinkType::canonical`] before matching a value that
/// may have been built by hand. `Debug` shows the variant as constructed.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum LinkType {
    /// `LINKTYPE_NULL` (0): BSD loopback encapsulation.
    Null,
    /// `LINKTYPE_ETHERNET` (1): IEEE 802.3 Ethernet.
    Ethernet,
    /// `LINKTYPE_RAW` (101): raw IPv4 or IPv6, version from the first nibble.
    Raw,
    /// `LINKTYPE_IEEE802_11` (105): IEEE 802.11 MAC frames without radio header.
    Ieee80211,
    /// `LINKTYPE_LINUX_SLL` (113): Linux "cooked" capture v1.
    LinuxSll,
    /// `LINKTYPE_IEEE802_11_RADIOTAP` (127): radiotap header followed by an 802.11 frame.
    Ieee80211Radiotap,
    /// `LINKTYPE_BLUETOOTH_HCI_H4` (187): Bluetooth HCI UART transport.
    BluetoothHciH4,
    /// `LINKTYPE_PPI` (192): Per-Packet Information header.
    Ppi,
    /// `LINKTYPE_IEEE802_15_4_WITHFCS` (195): IEEE 802.15.4 with FCS.
    Ieee802154WithFcs,
    /// `LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR` (201): HCI H4 with direction pseudo-header.
    BluetoothHciH4WithPhdr,
    /// `LINKTYPE_IPV4` (228): raw IPv4.
    Ipv4,
    /// `LINKTYPE_IPV6` (229): raw IPv6.
    Ipv6,
    /// `LINKTYPE_IEEE802_15_4_NOFCS` (230): IEEE 802.15.4 without FCS.
    Ieee802154NoFcs,
    /// `LINKTYPE_BLUETOOTH_LE_LL` (251): Bluetooth LE link-layer packets.
    BluetoothLeLl,
    /// `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR` (256): BLE link layer with pseudo-header.
    BluetoothLeLlWithPhdr,
    /// `LINKTYPE_NORDIC_BLE` (272): Nordic BLE sniffer pseudo-header.
    NordicBle,
    /// Any other value, including the private-use range 147..=162
    /// (`LINKTYPE_USER0`..`USER15`), which should not appear in shared files.
    Other(u16),
}

impl LinkType {
    /// Maps a registry value to a [`LinkType`].
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        match value {
            0 => Self::Null,
            1 => Self::Ethernet,
            101 => Self::Raw,
            105 => Self::Ieee80211,
            113 => Self::LinuxSll,
            127 => Self::Ieee80211Radiotap,
            187 => Self::BluetoothHciH4,
            192 => Self::Ppi,
            195 => Self::Ieee802154WithFcs,
            201 => Self::BluetoothHciH4WithPhdr,
            228 => Self::Ipv4,
            229 => Self::Ipv6,
            230 => Self::Ieee802154NoFcs,
            251 => Self::BluetoothLeLl,
            256 => Self::BluetoothLeLlWithPhdr,
            272 => Self::NordicBle,
            other => Self::Other(other),
        }
    }

    /// Returns the registry value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Null => 0,
            Self::Ethernet => 1,
            Self::Raw => 101,
            Self::Ieee80211 => 105,
            Self::LinuxSll => 113,
            Self::Ieee80211Radiotap => 127,
            Self::BluetoothHciH4 => 187,
            Self::Ppi => 192,
            Self::Ieee802154WithFcs => 195,
            Self::BluetoothHciH4WithPhdr => 201,
            Self::Ipv4 => 228,
            Self::Ipv6 => 229,
            Self::Ieee802154NoFcs => 230,
            Self::BluetoothLeLl => 251,
            Self::BluetoothLeLlWithPhdr => 256,
            Self::NordicBle => 272,
            Self::Other(v) => v,
        }
    }

    /// Returns the canonical form: the named variant if the registry value
    /// is listed (so `Other(1).canonical()` is `Ethernet`), otherwise
    /// `self` unchanged.
    #[must_use]
    pub const fn canonical(self) -> Self {
        Self::from_u16(self.to_u16())
    }

    /// Returns `true` for values in the private-use range 147..=162.
    #[must_use]
    pub const fn is_private_use(self) -> bool {
        matches!(self.to_u16(), 147..=162)
    }
}

impl PartialEq for LinkType {
    fn eq(&self, other: &Self) -> bool {
        self.to_u16() == other.to_u16()
    }
}

impl Eq for LinkType {}

impl Hash for LinkType {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Consistent with `PartialEq`: equal values hash the same.
        self.to_u16().hash(state);
    }
}

impl From<u16> for LinkType {
    fn from(value: u16) -> Self {
        Self::from_u16(value)
    }
}

impl From<LinkType> for u16 {
    fn from(value: LinkType) -> Self {
        value.to_u16()
    }
}

const FCS_PRESENT_BIT: u32 = 1 << 26;
const RESERVED_MASK: u32 = (1 << 27) | 0x03FF_0000;
const FCS_SHIFT: u32 = 28;

/// Decoded pcap "LinkType and additional information" field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkTypeField {
    link_type: LinkType,
    fcs_words: Option<u8>,
}

impl LinkTypeField {
    /// Creates a field without FCS length information.
    #[must_use]
    pub const fn new(link_type: LinkType) -> Self {
        Self {
            link_type,
            fcs_words: None,
        }
    }

    /// Creates a field that declares an FCS of `fcs_words` 16-bit words
    /// appended to each packet (e.g. 2 for a 4-byte Ethernet FCS).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFcsLength`] if `fcs_words > 15`.
    pub const fn with_fcs_words(link_type: LinkType, fcs_words: u8) -> Result<Self, Error> {
        if fcs_words > 15 {
            return Err(Error::InvalidFcsLength);
        }
        Ok(Self {
            link_type,
            fcs_words: Some(fcs_words),
        })
    }

    /// Link-layer type.
    #[must_use]
    pub const fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// FCS length in 16-bit words, if declared.
    #[must_use]
    pub const fn fcs_words(&self) -> Option<u8> {
        self.fcs_words
    }

    /// Encodes the 32-bit field value (before byte-order conversion).
    #[must_use]
    pub const fn to_u32(&self) -> u32 {
        let lt = self.link_type.to_u16() as u32;
        match self.fcs_words {
            // Masked to 4 bits by construction (`with_fcs_words` checks <= 15).
            Some(w) => lt | FCS_PRESENT_BIT | (((w & 0x0F) as u32) << FCS_SHIFT),
            None => lt,
        }
    }

    /// Decodes the 32-bit field value.
    ///
    /// # Errors
    ///
    /// [`Error::ReservedLinkTypeBits`] if the reserved bits are set. An FCS
    /// length with the "present" bit clear is ignored if it is zero and
    /// rejected otherwise (as reserved data).
    pub const fn from_u32(value: u32) -> Result<Self, Error> {
        if value & RESERVED_MASK != 0 {
            return Err(Error::ReservedLinkTypeBits);
        }
        let link_type = LinkType::from_u16((value & 0xFFFF) as u16);
        let fcs = ((value >> FCS_SHIFT) & 0x0F) as u8;
        if value & FCS_PRESENT_BIT != 0 {
            Ok(Self {
                link_type,
                fcs_words: Some(fcs),
            })
        } else if fcs != 0 {
            Err(Error::ReservedLinkTypeBits)
        } else {
            Ok(Self {
                link_type,
                fcs_words: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_values_round_trip() {
        for v in [0u16, 1, 101, 105, 113, 127, 187, 192, 195, 201, 228, 229, 230, 251, 256, 272] {
            let lt = LinkType::from_u16(v);
            assert!(!matches!(lt, LinkType::Other(_)), "value {v} should be named");
            assert_eq!(lt.to_u16(), v);
        }
    }

    #[test]
    fn unknown_values_map_to_other() {
        assert_eq!(LinkType::from_u16(2), LinkType::Other(2));
        assert_eq!(LinkType::from_u16(u16::MAX).to_u16(), u16::MAX);
    }

    #[test]
    fn decoding_is_canonical() {
        // A listed value never decodes to `Other`.
        assert!(matches!(LinkType::from_u16(1), LinkType::Ethernet));
        assert!(matches!(LinkType::from(105u16), LinkType::Ieee80211));
        assert!(matches!(LinkType::from_u16(2), LinkType::Other(2)));
    }

    #[test]
    fn hand_built_other_equals_named_variant() {
        use core::hash::BuildHasher;
        use std::collections::hash_map::RandomState;

        let manual = LinkType::Other(1);
        assert_eq!(manual, LinkType::Ethernet);
        assert_eq!(LinkType::Ethernet, manual);
        assert_eq!(manual.to_u16(), LinkType::Ethernet.to_u16());
        assert!(matches!(manual.canonical(), LinkType::Ethernet));
        assert!(matches!(LinkType::Other(2).canonical(), LinkType::Other(2)));
        assert_ne!(LinkType::Other(2), LinkType::Ethernet);
        assert_ne!(LinkType::Other(2), LinkType::Other(3));
        // Hash agrees with Eq (same hasher state for both values).
        let s = RandomState::new();
        assert_eq!(s.hash_one(manual), s.hash_one(LinkType::Ethernet));
        // Fields built from either form are equal and encode the same.
        let a = LinkTypeField::new(manual);
        let b = LinkTypeField::new(LinkType::Ethernet);
        assert_eq!(a, b);
        assert_eq!(a.to_u32(), b.to_u32());
        assert_eq!(LinkTypeField::from_u32(a.to_u32()), Ok(b));
    }

    #[test]
    fn private_use_range_boundaries() {
        assert!(!LinkType::from_u16(146).is_private_use());
        assert!(LinkType::from_u16(147).is_private_use());
        assert!(LinkType::from_u16(162).is_private_use());
        assert!(!LinkType::from_u16(163).is_private_use());
    }

    #[test]
    fn field_without_fcs() {
        let f = LinkTypeField::new(LinkType::Ethernet);
        assert_eq!(f.to_u32(), 1);
        assert_eq!(LinkTypeField::from_u32(1), Ok(f));
    }

    #[test]
    fn field_with_fcs_bits() {
        // Ethernet with a 4-byte FCS = 2 words:
        // 0x2000_0000 (2 << 28) | 0x0400_0000 (present bit 26) | 1 = 0x2400_0001.
        let f = LinkTypeField::with_fcs_words(LinkType::Ethernet, 2).unwrap();
        assert_eq!(f.to_u32(), 0x2400_0001);
        assert_eq!(LinkTypeField::from_u32(0x2400_0001), Ok(f));
        assert_eq!(f.fcs_words(), Some(2));
    }

    #[test]
    fn fcs_bounds() {
        assert!(LinkTypeField::with_fcs_words(LinkType::Ethernet, 15).is_ok());
        assert_eq!(
            LinkTypeField::with_fcs_words(LinkType::Ethernet, 16),
            Err(Error::InvalidFcsLength)
        );
    }

    #[test]
    fn reserved_bits_rejected() {
        assert_eq!(LinkTypeField::from_u32(0x0001_0001), Err(Error::ReservedLinkTypeBits));
        assert_eq!(LinkTypeField::from_u32(0x0200_0001), Err(Error::ReservedLinkTypeBits));
        assert_eq!(LinkTypeField::from_u32(0x0800_0001), Err(Error::ReservedLinkTypeBits));
        // FCS length without the present bit.
        assert_eq!(LinkTypeField::from_u32(0x1000_0001), Err(Error::ReservedLinkTypeBits));
    }
}
