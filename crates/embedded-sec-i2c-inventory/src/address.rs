//! I2C bus identifiers, validated 7-bit / 10-bit addresses and the reserved
//! 7-bit address classes.
//!
//! Reserved addresses follow the I2C-bus specification and user manual
//! (NXP UM10204, Rev. 7.0, 2021-10-01), §3.1.12 "Reserved addresses"
//! (paraphrased, not reproduced): the two address groups `0000 XXX` and
//! `1111 XXX` are reserved. `0000 000` is the general call address (write)
//! or START byte (read); `0000 001` the CBUS address; `0000 010` is reserved
//! for a different bus format; `0000 011` for future purposes; `0000 1XX`
//! is the Hs-mode controller code; `1111 1XX` is used for the device ID
//! procedure; `1111 0XX` introduces 10-bit target addressing.

use core::fmt;

use crate::Error;

/// Caller-defined identifier of a physical I2C bus (controller instance,
/// mux channel, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BusId(pub u8);

/// First non-reserved 7-bit address.
pub const FIRST_DEVICE_ADDRESS: u8 = 0x08;
/// Last non-reserved 7-bit address.
pub const LAST_DEVICE_ADDRESS: u8 = 0x77;
/// Number of non-reserved 7-bit addresses (0x08..=0x77).
pub const DEVICE_ADDRESS_COUNT: usize = 112;

/// Purpose of a reserved 7-bit address (UM10204 §3.1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReservedClass {
    /// 0x00: general call address (R/W = 0) or START byte (R/W = 1).
    GeneralCallOrStartByte,
    /// 0x01: CBUS address.
    Cbus,
    /// 0x02: reserved for a different bus format.
    DifferentBusFormat,
    /// 0x03: reserved for future purposes.
    FutureUse,
    /// 0x04..=0x07: Hs-mode controller code.
    HsModeControllerCode,
    /// 0x78..=0x7B: first byte of 10-bit target addressing.
    TenBitAddressing,
    /// 0x7C..=0x7F: device ID procedure.
    DeviceId,
}

/// A 7-bit I2C address (0x00..=0x7F, without the R/W bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address7(u8);

impl Address7 {
    /// Validates the range only; reserved addresses are accepted so they can
    /// be classified. Use [`Address7::new_device`] to also reject them.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAddress`] for values above 0x7F (for example an 8-bit
    /// address that still includes the R/W bit).
    pub const fn new(raw: u8) -> Result<Self, Error> {
        if raw > 0x7F {
            Err(Error::InvalidAddress(raw as u16))
        } else {
            Ok(Self(raw))
        }
    }

    /// Validates the range and rejects reserved addresses.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAddress`] above 0x7F, [`Error::ReservedAddress`] for
    /// 0x00..=0x07 and 0x78..=0x7F.
    pub const fn new_device(raw: u8) -> Result<Self, Error> {
        match Self::new(raw) {
            Ok(a) => {
                if a.is_reserved() {
                    Err(Error::ReservedAddress(raw))
                } else {
                    Ok(a)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// The raw 7-bit value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Reserved-address class, or `None` for an ordinary device address.
    #[must_use]
    pub const fn reserved_class(self) -> Option<ReservedClass> {
        match self.0 {
            0x00 => Some(ReservedClass::GeneralCallOrStartByte),
            0x01 => Some(ReservedClass::Cbus),
            0x02 => Some(ReservedClass::DifferentBusFormat),
            0x03 => Some(ReservedClass::FutureUse),
            0x04..=0x07 => Some(ReservedClass::HsModeControllerCode),
            0x78..=0x7B => Some(ReservedClass::TenBitAddressing),
            0x7C..=0x7F => Some(ReservedClass::DeviceId),
            _ => None,
        }
    }

    /// `true` for 0x00..=0x07 and 0x78..=0x7F.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        self.reserved_class().is_some()
    }
}

impl fmt::Display for Address7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#04x}", self.0)
    }
}

/// A 10-bit I2C address (0x000..=0x3FF). Recorded only; this crate does not
/// probe 10-bit addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address10(u16);

impl Address10 {
    /// Validates the 10-bit range.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAddress`] above 0x3FF.
    pub const fn new(raw: u16) -> Result<Self, Error> {
        if raw > 0x3FF {
            Err(Error::InvalidAddress(raw))
        } else {
            Ok(Self(raw))
        }
    }

    /// The raw 10-bit value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Address10 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#05x}", self.0)
    }
}

/// A device address in either addressing mode. Orders 7-bit before 10-bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceAddress {
    /// 7-bit address.
    Seven(Address7),
    /// 10-bit address.
    Ten(Address10),
}

impl DeviceAddress {
    /// `true` for 10-bit addresses.
    #[must_use]
    pub const fn is_ten_bit(self) -> bool {
        matches!(self, Self::Ten(_))
    }
}

impl From<Address7> for DeviceAddress {
    fn from(a: Address7) -> Self {
        Self::Seven(a)
    }
}

impl From<Address10> for DeviceAddress {
    fn from(a: Address10) -> Self {
        Self::Ten(a)
    }
}

impl fmt::Display for DeviceAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seven(a) => fmt::Display::fmt(a, f),
            Self::Ten(a) => write!(f, "{a} (10-bit)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn range_validation() {
        assert!(Address7::new(0x00).is_ok());
        assert!(Address7::new(0x7F).is_ok());
        assert_eq!(Address7::new(0x80), Err(Error::InvalidAddress(0x80)));
        assert_eq!(Address7::new(0xFF), Err(Error::InvalidAddress(0xFF)));
        assert!(Address10::new(0x3FF).is_ok());
        assert_eq!(Address10::new(0x400), Err(Error::InvalidAddress(0x400)));
    }

    #[test]
    fn reserved_classes_per_um10204() {
        let class = |raw| Address7::new(raw).unwrap().reserved_class();
        assert_eq!(class(0x00), Some(ReservedClass::GeneralCallOrStartByte));
        assert_eq!(class(0x01), Some(ReservedClass::Cbus));
        assert_eq!(class(0x02), Some(ReservedClass::DifferentBusFormat));
        assert_eq!(class(0x03), Some(ReservedClass::FutureUse));
        assert_eq!(class(0x04), Some(ReservedClass::HsModeControllerCode));
        assert_eq!(class(0x07), Some(ReservedClass::HsModeControllerCode));
        assert_eq!(class(0x08), None);
        assert_eq!(class(0x77), None);
        assert_eq!(class(0x78), Some(ReservedClass::TenBitAddressing));
        assert_eq!(class(0x7B), Some(ReservedClass::TenBitAddressing));
        assert_eq!(class(0x7C), Some(ReservedClass::DeviceId));
        assert_eq!(class(0x7F), Some(ReservedClass::DeviceId));
    }

    #[test]
    fn non_reserved_count_matches_constant() {
        let n = (0u8..=0x7F)
            .filter(|&r| !Address7::new(r).unwrap().is_reserved())
            .count();
        assert_eq!(n, DEVICE_ADDRESS_COUNT);
        let span = usize::from(LAST_DEVICE_ADDRESS - FIRST_DEVICE_ADDRESS) + 1;
        assert_eq!(span, DEVICE_ADDRESS_COUNT);
    }

    #[test]
    fn new_device_rejects_reserved() {
        assert_eq!(Address7::new_device(0x07), Err(Error::ReservedAddress(0x07)));
        assert_eq!(Address7::new_device(0x78), Err(Error::ReservedAddress(0x78)));
        assert_eq!(Address7::new_device(0x80), Err(Error::InvalidAddress(0x80)));
        assert_eq!(Address7::new_device(0x08).map(Address7::get), Ok(0x08));
        assert_eq!(Address7::new_device(0x77).map(Address7::get), Ok(0x77));
    }

    #[test]
    fn display_and_ordering() {
        assert_eq!(Address7::new(0x48).unwrap().to_string(), "0x48");
        assert_eq!(Address10::new(0x123).unwrap().to_string(), "0x123");
        let seven = DeviceAddress::from(Address7::new(0x77).unwrap());
        let ten = DeviceAddress::from(Address10::new(0x000).unwrap());
        assert!(seven < ten);
        assert!(ten.is_ten_bit());
        assert_eq!(ten.to_string(), "0x000 (10-bit)");
    }
}
