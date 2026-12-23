//! Meter addresses and other values that point to a household.

use core::fmt;

use crate::framing::Cursor;
use crate::Error;

/// Manufacturer code: three letters of five bits each, and one flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Manufacturer(u16);

impl Manufacturer {
    /// Wraps the raw 16-bit field.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// The code for three capital letters. `None` for anything else.
    #[must_use]
    pub fn from_letters(letters: [u8; 3]) -> Option<Self> {
        let mut raw = 0u16;
        for letter in letters {
            if !letter.is_ascii_uppercase() {
                return None;
            }
            raw = (raw << 5) | u16::from(letter - b'@');
        }
        Some(Self(raw))
    }

    /// The raw 16-bit field.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// The three letters. `None` if the field does not hold letters.
    #[must_use]
    pub fn letters(self) -> Option<[char; 3]> {
        let letter = |shift: u16| match (self.0 >> shift) & 0x1F {
            // At most 26, so the conversion keeps the value.
            value @ 1..=26 => Some(char::from(b'@' + value as u8)),
            _ => None,
        };
        Some([letter(10)?, letter(5)?, letter(0)?])
    }

    /// Whether the sender claims a globally unique address (top bit clear).
    #[must_use]
    pub const fn claims_unique_address(self) -> bool {
        self.0 & 0x8000 == 0
    }
}

/// Device type byte of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceType(u8);

impl DeviceType {
    /// Wraps the raw byte.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// The raw byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Name of the common types (OMS Vol. 2 issue 5.0.1 §2.3). `None` for
    /// types that this crate has no name for.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0x00 => "other",
            0x02 => "electricity meter",
            0x03 => "gas meter",
            0x04 | 0x0C => "heat meter",
            0x06 => "warm water meter",
            0x07 => "water meter",
            0x08 => "heat cost allocator",
            0x0A | 0x0B => "cooling meter",
            0x0D => "combined heat and cooling meter",
            0x15 => "hot water meter",
            0x16 => "cold water meter",
            0x1A => "smoke alarm device",
            0x20 => "breaker",
            0x21 => "valve",
            0x25 => "customer unit",
            0x28 => "waste water meter",
            0x31 => "communication controller",
            0x32 => "unidirectional repeater",
            0x33 => "bidirectional repeater",
            0x36 => "radio converter, system side",
            0x37 => "radio converter, meter side",
            0x38 => "wired adapter",
            _ => return None,
        })
    }

    /// Whether the type is an adapter that sends for a wired meter.
    #[must_use]
    pub const fn is_adapter(self) -> bool {
        matches!(self.0, 0x36..=0x38)
    }
}

/// Address of a meter or another device. It belongs to a household, so
/// `Debug` hides it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MeterAddress {
    manufacturer: Manufacturer,
    /// Eight decimal digits, two per byte, low byte first.
    identification: [u8; 4],
    version: u8,
    device_type: DeviceType,
}

impl MeterAddress {
    /// Builds an address from the values on the label of a meter.
    ///
    /// `None` if `identification` has more than eight digits.
    #[must_use]
    pub fn new(
        manufacturer: Manufacturer,
        identification: u32,
        version: u8,
        device_type: DeviceType,
    ) -> Option<Self> {
        if identification > 99_999_999 {
            return None;
        }
        let mut rest = identification;
        let mut digits = [0u8; 4];
        for byte in &mut digits {
            // Below 100, so the conversion keeps the value.
            let pair = (rest % 100) as u8;
            *byte = ((pair / 10) << 4) | (pair % 10);
            rest /= 100;
        }
        Some(Self { manufacturer, identification: digits, version, device_type })
    }

    /// Reads the order of the lower layers: manufacturer first.
    pub(crate) fn read_link_order(cursor: &mut Cursor<'_>) -> Result<Self, Error> {
        let manufacturer = Manufacturer(cursor.u16_le()?);
        let identification = cursor.array()?;
        Self::finish(manufacturer, identification, cursor)
    }

    /// Reads the order of the transport header: identification number first.
    pub(crate) fn read_transport_order(cursor: &mut Cursor<'_>) -> Result<Self, Error> {
        let identification = cursor.array()?;
        let manufacturer = Manufacturer(cursor.u16_le()?);
        Self::finish(manufacturer, identification, cursor)
    }

    fn finish(
        manufacturer: Manufacturer,
        identification: [u8; 4],
        cursor: &mut Cursor<'_>,
    ) -> Result<Self, Error> {
        let version = cursor.u8()?;
        let device_type = DeviceType(cursor.u8()?);
        Ok(Self { manufacturer, identification, version, device_type })
    }

    /// Manufacturer.
    #[must_use]
    pub const fn manufacturer(&self) -> Manufacturer {
        self.manufacturer
    }

    /// Identification number, as on the label. Treat it as personal data.
    ///
    /// `None` if the field does not hold decimal digits.
    #[must_use]
    pub fn identification(&self) -> Option<u32> {
        let mut number = 0u32;
        for byte in self.identification.iter().rev() {
            let (high, low) = (byte >> 4, byte & 0x0F);
            if high > 9 || low > 9 {
                return None;
            }
            // At most 99 999 999, so this cannot overflow.
            number = number * 100 + u32::from(high) * 10 + u32::from(low);
        }
        Some(number)
    }

    /// Version byte, chosen by the manufacturer.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Device type.
    #[must_use]
    pub const fn device_type(&self) -> DeviceType {
        self.device_type
    }

    /// The address in the order of the link layer. Treat it as personal data.
    #[must_use]
    pub const fn to_link_bytes(&self) -> [u8; 8] {
        let [m0, m1] = self.manufacturer.0.to_le_bytes();
        let [i0, i1, i2, i3] = self.identification;
        [m0, m1, i0, i1, i2, i3, self.version, self.device_type.0]
    }

    /// Whether letters and digits are what they should be.
    pub(crate) fn is_regular(&self) -> bool {
        self.manufacturer.letters().is_some() && self.identification().is_some()
    }
}

impl fmt::Debug for MeterAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MeterAddress(<redacted>)")
    }
}

/// A counter that grows over the life of a meter. Two logs with the same or
/// neighbouring values are from the same meter, so `Debug` hides it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkableNumber(u32);

impl LinkableNumber {
    pub(crate) const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Debug for LinkableNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkableNumber(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::testing::with_cursor;
    use std::format;

    #[test]
    fn manufacturer_letters() {
        // E = 5, L = 12, S = 19: 5 * 1024 + 12 * 32 + 19 = 5523 = 0x1593.
        let code = Manufacturer::from_letters(*b"ELS").unwrap();
        assert_eq!(code.raw(), 0x1593);
        assert_eq!(code.letters(), Some(['E', 'L', 'S']));
        assert!(code.claims_unique_address());
        let local = Manufacturer::new(0x9593);
        assert_eq!(local.letters(), Some(['E', 'L', 'S']));
        assert!(!local.claims_unique_address());
        assert_eq!(Manufacturer::from_letters(*b"eLS"), None);
        assert_eq!(Manufacturer::from_letters(*b"E1S"), None);
        assert_eq!(Manufacturer::new(0).letters(), None);
        // 27 is behind Z.
        assert_eq!(Manufacturer::new(0x041B).letters(), None);
    }

    #[test]
    fn identification_digits() {
        let maker = Manufacturer::from_letters(*b"AAA").unwrap();
        let water = DeviceType::new(0x07);
        let address = MeterAddress::new(maker, 12_345_678, 1, water).unwrap();
        // AAA = 1 * 1024 + 1 * 32 + 1 = 0x0421.
        assert_eq!(address.to_link_bytes(), [0x21, 0x04, 0x78, 0x56, 0x34, 0x12, 1, 7]);
        assert_eq!(address.identification(), Some(12_345_678));
        assert_eq!(MeterAddress::new(maker, 100_000_000, 1, water), None);
        let largest = MeterAddress::new(maker, 99_999_999, 1, water).unwrap();
        assert_eq!(largest.identification(), Some(99_999_999));
    }

    #[test]
    fn both_orders_give_the_same_address() {
        let link = [0x21, 0x04, 0x78, 0x56, 0x34, 0x12, 1, 7];
        let transport = [0x78, 0x56, 0x34, 0x12, 0x21, 0x04, 1, 7];
        let a = with_cursor(&link, |mut c| MeterAddress::read_link_order(&mut c)).unwrap();
        let b = with_cursor(&transport, |mut c| MeterAddress::read_transport_order(&mut c));
        assert_eq!(b, Ok(a));
        assert!(a.is_regular());
        let short = with_cursor(&link[..7], |mut c| MeterAddress::read_link_order(&mut c));
        assert_eq!(short, Err(Error::HeaderTruncated));
    }

    #[test]
    fn letters_in_the_number_are_not_a_number() {
        let bytes = [0x21, 0x04, 0x7A, 0x56, 0x34, 0x12, 1, 7];
        let address = with_cursor(&bytes, |mut c| MeterAddress::read_link_order(&mut c)).unwrap();
        assert_eq!(address.identification(), None);
        assert!(!address.is_regular());
    }

    #[test]
    fn debug_shows_nothing() {
        let maker = Manufacturer::from_letters(*b"AAA").unwrap();
        let address = MeterAddress::new(maker, 12_345_678, 1, DeviceType::new(7)).unwrap();
        assert_eq!(format!("{address:?}"), "MeterAddress(<redacted>)");
        assert_eq!(format!("{:?}", LinkableNumber::new(77)), "LinkableNumber(<redacted>)");
    }

    #[test]
    fn device_types() {
        assert_eq!(DeviceType::new(0x07).name(), Some("water meter"));
        assert_eq!(DeviceType::new(0xFE).name(), None);
        assert!(DeviceType::new(0x36).is_adapter());
        assert!(DeviceType::new(0x38).is_adapter());
        assert!(!DeviceType::new(0x35).is_adapter());
        assert!(!DeviceType::new(0x39).is_adapter());
    }
}
