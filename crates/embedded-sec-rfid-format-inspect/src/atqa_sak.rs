//! ATQA and SAK interpretation (ISO/IEC 14443-3 Type A), paraphrased.
//!
//! Bit numbering follows the standard: b1 is the least significant bit.

/// UID size announced by ATQA bits b8..b7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UidSize {
    /// `00`: single size, 4 bytes.
    Single,
    /// `01`: double size, 7 bytes.
    Double,
    /// `10`: triple size, 10 bytes.
    Triple,
    /// `11`: reserved for future use.
    Rfu,
}

impl UidSize {
    /// Expected UID length in bytes, `None` for [`UidSize::Rfu`].
    #[must_use]
    pub const fn expected_len(self) -> Option<usize> {
        match self {
            Self::Single => Some(4),
            Self::Double => Some(7),
            Self::Triple => Some(10),
            Self::Rfu => None,
        }
    }

    /// Number of cascade levels (1–3), `None` for [`UidSize::Rfu`].
    #[must_use]
    pub const fn cascade_levels(self) -> Option<u8> {
        match self {
            Self::Single => Some(1),
            Self::Double => Some(2),
            Self::Triple => Some(3),
            Self::Rfu => None,
        }
    }
}

/// Answer To Request, Type A (16 bits, b16..b1).
///
/// Datasheets usually print ATQA as a 16-bit value such as `0x0044`
/// ([`Atqa::from_u16`]). On the air the least significant byte is sent first
/// ([`Atqa::from_wire`]); readers differ in which order they report, so check
/// your reader's documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Atqa(u16);

impl Atqa {
    /// Mask of the bit-frame anti-collision bits b5..b1.
    pub const ANTICOLLISION_MASK: u16 = 0x001F;
    /// Mask of the RFU bits b6 and b16..b13.
    pub const RFU_MASK: u16 = 0xF020;
    /// Mask of the proprietary coding bits b12..b9.
    pub const PROPRIETARY_MASK: u16 = 0x0F00;

    /// From the 16-bit value as printed in datasheets (b16..b1).
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        Self(value)
    }

    /// From the two bytes in air order: first byte holds b8..b1.
    #[must_use]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// The 16-bit value (b16..b1).
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// UID size from bits b8..b7.
    #[must_use]
    pub const fn uid_size(self) -> UidSize {
        match (self.0 >> 6) & 0b11 {
            0b00 => UidSize::Single,
            0b01 => UidSize::Double,
            0b10 => UidSize::Triple,
            _ => UidSize::Rfu,
        }
    }

    /// Bit-frame anti-collision bits b5..b1.
    #[must_use]
    pub const fn anticollision_bits(self) -> u8 {
        (self.0 & Self::ANTICOLLISION_MASK) as u8
    }

    /// `true` when exactly one of b5..b1 is set, as the standard requires.
    #[must_use]
    pub const fn has_single_anticollision_bit(self) -> bool {
        self.anticollision_bits().count_ones() == 1
    }

    /// RFU bits (b6, b16..b13) that are set; zero for a conforming ATQA.
    #[must_use]
    pub const fn rfu_bits(self) -> u16 {
        self.0 & Self::RFU_MASK
    }

    /// Proprietary coding bits b12..b9, shifted down (0..=15).
    #[must_use]
    pub const fn proprietary_bits(self) -> u8 {
        ((self.0 & Self::PROPRIETARY_MASK) >> 8) as u8
    }
}

/// Select Acknowledge (one byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sak(u8);

impl Sak {
    /// b3: cascade bit, UID not complete.
    pub const CASCADE_BIT: u8 = 0x04;
    /// b6: with b3 clear, PICC compliant with ISO/IEC 14443-4.
    pub const ISO14443_4_BIT: u8 = 0x20;

    /// Wraps a SAK byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// The raw byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// `true` when the cascade bit (b3) is clear: this SAK completes the UID.
    #[must_use]
    pub const fn is_uid_complete(self) -> bool {
        self.0 & Self::CASCADE_BIT == 0
    }

    /// `true` when the UID is complete and b6 signals ISO/IEC 14443-4 support.
    #[must_use]
    pub const fn is_iso14443_4_compliant(self) -> bool {
        self.is_uid_complete() && self.0 & Self::ISO14443_4_BIT != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_size_codes() {
        // b8..b7 = bits 7..6 of the low byte.
        assert_eq!(Atqa::from_u16(0x0004).uid_size(), UidSize::Single); // 0000_0100
        assert_eq!(Atqa::from_u16(0x0044).uid_size(), UidSize::Double); // 0100_0100
        assert_eq!(Atqa::from_u16(0x0084).uid_size(), UidSize::Triple); // 1000_0100
        assert_eq!(Atqa::from_u16(0x00C4).uid_size(), UidSize::Rfu); // 1100_0100
        assert_eq!(UidSize::Rfu.expected_len(), None);
        assert_eq!(UidSize::Triple.cascade_levels(), Some(3));
    }

    #[test]
    fn wire_order_is_little_endian() {
        // Air order: first byte b8..b1 = 0x44, second byte b16..b9 = 0x03.
        assert_eq!(Atqa::from_wire([0x44, 0x03]).to_u16(), 0x0344);
        assert_eq!(Atqa::from_wire([0x44, 0x03]).proprietary_bits(), 0x3);
    }

    #[test]
    fn anticollision_bit_count() {
        assert!(Atqa::from_u16(0x0001).has_single_anticollision_bit());
        assert!(Atqa::from_u16(0x0010).has_single_anticollision_bit());
        assert!(!Atqa::from_u16(0x0000).has_single_anticollision_bit());
        assert!(!Atqa::from_u16(0x0003).has_single_anticollision_bit());
        // b6 (0x20) is RFU, not an anti-collision bit.
        assert!(!Atqa::from_u16(0x0020).has_single_anticollision_bit());
    }

    #[test]
    fn rfu_bits() {
        assert_eq!(Atqa::from_u16(0x0344).rfu_bits(), 0);
        assert_eq!(Atqa::from_u16(0x0024).rfu_bits(), 0x0020);
        assert_eq!(Atqa::from_u16(0x8004).rfu_bits(), 0x8000);
    }

    #[test]
    fn sak_bits() {
        assert!(Sak::from_byte(0x08).is_uid_complete());
        assert!(!Sak::from_byte(0x08).is_iso14443_4_compliant());
        assert!(Sak::from_byte(0x20).is_iso14443_4_compliant());
        // Cascade bit set: not complete, so not -4 compliant even with b6.
        assert!(!Sak::from_byte(0x24).is_uid_complete());
        assert!(!Sak::from_byte(0x24).is_iso14443_4_compliant());
    }
}
