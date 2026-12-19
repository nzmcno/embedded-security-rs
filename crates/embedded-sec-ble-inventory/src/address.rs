//! Bluetooth device addresses and LE address sub-types (Core Spec Vol 6
//! Part B §1.3).

use core::fmt;

/// A 48-bit Bluetooth device address stored most significant octet first
/// (the order of the usual `AA:BB:CC:DD:EE:FF` text form).
///
/// HCI events carry addresses least significant octet first; use
/// [`BdAddr::from_le_bytes`] for those.
///
/// `Debug` is redacted because addresses are personal data. `Display` prints
/// the full address and is an explicit opt-in by the caller.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BdAddr([u8; 6]);

impl BdAddr {
    /// From octets in text order (most significant first).
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// From octets in HCI/wire order (least significant first).
    #[must_use]
    pub const fn from_le_bytes(b: [u8; 6]) -> Self {
        Self([b[5], b[4], b[3], b[2], b[1], b[0]])
    }

    /// Octets in text order (most significant first).
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 6] {
        self.0
    }

    /// Octets in HCI/wire order (least significant first).
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 6] {
        let b = self.0;
        [b[5], b[4], b[3], b[2], b[1], b[0]]
    }

    /// Derives the address kind. For random addresses the two most
    /// significant bits select the sub-type (Core Spec Vol 6 Part B §1.3.2):
    /// `0b11` static, `0b01` resolvable private, `0b00` non-resolvable
    /// private, `0b10` reserved.
    #[must_use]
    pub const fn kind(self, address_type: AddressType) -> AddressKind {
        match address_type {
            AddressType::Public => AddressKind::Public,
            AddressType::Random => match self.0[0] >> 6 {
                0b11 => AddressKind::RandomStatic,
                0b01 => AddressKind::ResolvablePrivate,
                0b00 => AddressKind::NonResolvablePrivate,
                _ => AddressKind::RandomReserved,
            },
        }
    }

    /// Checks the "random part" rule of Core Spec Vol 6 Part B §1.3.2: the
    /// random part must contain at least one 0 bit and at least one 1 bit.
    /// For static and non-resolvable private addresses the random part is the
    /// lower 46 bits; for resolvable private addresses it is the lower 22 bits
    /// of `prand` (the upper 24 bits of the address).
    ///
    /// Returns `true` for public addresses (no rule applies) and `false` for
    /// the reserved random sub-type. This is a syntactic check only; it cannot
    /// detect, for example, a non-resolvable private address equal to a
    /// public address.
    #[must_use]
    pub const fn is_well_formed(self, address_type: AddressType) -> bool {
        let b = self.0;
        match self.kind(address_type) {
            AddressKind::Public => true,
            AddressKind::RandomReserved => false,
            AddressKind::RandomStatic | AddressKind::NonResolvablePrivate => {
                let zeros = b[0] & 0x3F == 0
                    && b[1] == 0
                    && b[2] == 0
                    && b[3] == 0
                    && b[4] == 0
                    && b[5] == 0;
                let ones = b[0] & 0x3F == 0x3F
                    && b[1] == 0xFF
                    && b[2] == 0xFF
                    && b[3] == 0xFF
                    && b[4] == 0xFF
                    && b[5] == 0xFF;
                !zeros && !ones
            }
            AddressKind::ResolvablePrivate => {
                let zeros = b[0] & 0x3F == 0 && b[1] == 0 && b[2] == 0;
                let ones = b[0] & 0x3F == 0x3F && b[1] == 0xFF && b[2] == 0xFF;
                !zeros && !ones
            }
        }
    }
}

impl fmt::Debug for BdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BdAddr(<redacted>)")
    }
}

impl fmt::Display for BdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// Address type as reported alongside the address (public or random).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AddressType {
    /// Public device address (IEEE-assigned).
    Public,
    /// Random device address; see [`AddressKind`] for the sub-type.
    Random,
}

impl AddressType {
    /// Maps an HCI LE Advertising Report `Address_Type` value: 0x00 public,
    /// 0x01 random, 0x02 public identity (controller-resolved), 0x03 random
    /// (static) identity (controller-resolved). Other values return `None`.
    ///
    /// The "resolved by the controller" information of 0x02/0x03 is not kept.
    #[must_use]
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 | 0x02 => Some(Self::Public),
            0x01 | 0x03 => Some(Self::Random),
            _ => None,
        }
    }
}

/// Derived address kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AddressKind {
    /// Public device address.
    Public,
    /// Random static address (top bits `0b11`); stable until power cycle or
    /// operator change.
    RandomStatic,
    /// Resolvable private address (top bits `0b01`); rotates, resolvable only
    /// with the peer's IRK (not done by this crate).
    ResolvablePrivate,
    /// Non-resolvable private address (top bits `0b00`); rotates.
    NonResolvablePrivate,
    /// Random address with reserved top bits `0b10`.
    RandomReserved,
}

impl AddressKind {
    /// `true` for private (rotating) address kinds.
    #[must_use]
    pub const fn is_private(self) -> bool {
        matches!(self, Self::ResolvablePrivate | Self::NonResolvablePrivate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_order() {
        let a = BdAddr::from_le_bytes([0x01, 0x00, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(a.to_be_bytes(), [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(a.to_le_bytes(), [0x01, 0x00, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(std::format!("{a}"), "02:00:00:00:00:01");
        assert_eq!(std::format!("{a:?}"), "BdAddr(<redacted>)");
    }

    #[test]
    fn sub_types_from_top_bits() {
        let t = AddressType::Random;
        assert_eq!(BdAddr::from_be_bytes([0xC0, 0, 0, 0, 0, 1]).kind(t), AddressKind::RandomStatic);
        assert_eq!(BdAddr::from_be_bytes([0x40, 0x12, 0x34, 0x56, 0x78, 0x9A]).kind(t), AddressKind::ResolvablePrivate);
        assert_eq!(BdAddr::from_be_bytes([0x00, 0x12, 0x34, 0x56, 0x78, 0x9A]).kind(t), AddressKind::NonResolvablePrivate);
        assert_eq!(BdAddr::from_be_bytes([0x80, 0, 0, 0, 0, 1]).kind(t), AddressKind::RandomReserved);
        // Public type ignores the top bits.
        assert_eq!(BdAddr::from_be_bytes([0xC0, 0, 0, 0, 0, 1]).kind(AddressType::Public), AddressKind::Public);
    }

    #[test]
    fn random_part_rule() {
        let r = AddressType::Random;
        // Static with all-zero random part: C0:00:00:00:00:00.
        assert!(!BdAddr::from_be_bytes([0xC0, 0, 0, 0, 0, 0]).is_well_formed(r));
        // Static with all-one random part: FF:FF:FF:FF:FF:FF.
        assert!(!BdAddr::from_be_bytes([0xFF; 6]).is_well_formed(r));
        assert!(BdAddr::from_be_bytes([0xC0, 0, 0, 0, 0, 1]).is_well_formed(r));
        // RPA with prand random part all zero (40:00:00) is invalid even if hash is non-zero.
        assert!(!BdAddr::from_be_bytes([0x40, 0x00, 0x00, 0x12, 0x34, 0x56]).is_well_formed(r));
        assert!(!BdAddr::from_be_bytes([0x7F, 0xFF, 0xFF, 0x12, 0x34, 0x56]).is_well_formed(r));
        assert!(BdAddr::from_be_bytes([0x40, 0x00, 0x01, 0x00, 0x00, 0x00]).is_well_formed(r));
        // NRPA all zero.
        assert!(!BdAddr::from_be_bytes([0; 6]).is_well_formed(r));
        // Reserved.
        assert!(!BdAddr::from_be_bytes([0x80, 0, 0, 0, 0, 1]).is_well_formed(r));
        // Public: no rule.
        assert!(BdAddr::from_be_bytes([0; 6]).is_well_formed(AddressType::Public));
    }

    #[test]
    fn hci_address_type() {
        assert_eq!(AddressType::from_hci(0), Some(AddressType::Public));
        assert_eq!(AddressType::from_hci(1), Some(AddressType::Random));
        assert_eq!(AddressType::from_hci(2), Some(AddressType::Public));
        assert_eq!(AddressType::from_hci(3), Some(AddressType::Random));
        assert_eq!(AddressType::from_hci(4), None);
        assert_eq!(AddressType::from_hci(0xFF), None);
    }

    #[test]
    fn private_kinds() {
        assert!(AddressKind::ResolvablePrivate.is_private());
        assert!(AddressKind::NonResolvablePrivate.is_private());
        assert!(!AddressKind::RandomStatic.is_private());
        assert!(!AddressKind::Public.is_private());
    }
}
