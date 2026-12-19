//! AD type code points.
//!
//! Values from Bluetooth SIG Assigned Numbers, section "Common Data Types"
//! (paraphrased; names shortened). Formats are defined in the Supplement to
//! the Core Specification (CSS) Part A §1.

use core::fmt;

/// Advertising data (AD) type octet.
///
/// Code points without a named variant map to [`AdType::Unknown`].
/// [`AdType::from_u8`] never produces `Unknown(x)` for a code point that has a
/// named variant, so `AdType::from_u8(x).to_u8() == x` for every `x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdType {
    /// 0x01 Flags (CSS Part A §1.3).
    Flags,
    /// 0x02 Incomplete List of 16-bit Service Class UUIDs.
    IncompleteUuids16,
    /// 0x03 Complete List of 16-bit Service Class UUIDs.
    CompleteUuids16,
    /// 0x04 Incomplete List of 32-bit Service Class UUIDs.
    IncompleteUuids32,
    /// 0x05 Complete List of 32-bit Service Class UUIDs.
    CompleteUuids32,
    /// 0x06 Incomplete List of 128-bit Service Class UUIDs.
    IncompleteUuids128,
    /// 0x07 Complete List of 128-bit Service Class UUIDs.
    CompleteUuids128,
    /// 0x08 Shortened Local Name (CSS Part A §1.2).
    ShortenedLocalName,
    /// 0x09 Complete Local Name (CSS Part A §1.2).
    CompleteLocalName,
    /// 0x0A TX Power Level (CSS Part A §1.5).
    TxPowerLevel,
    /// 0x0D Class of Device (BR/EDR, out-of-band use).
    ClassOfDevice,
    /// 0x0E Simple Pairing Hash C-192 (out-of-band pairing data).
    SimplePairingHashC192,
    /// 0x0F Simple Pairing Randomizer R-192 (out-of-band pairing data).
    SimplePairingRandomizerR192,
    /// 0x10 Security Manager TK Value (LE meaning; the same code point is
    /// Device ID in BR/EDR EIR data).
    SecurityManagerTkValue,
    /// 0x11 Security Manager Out of Band Flags.
    SecurityManagerOobFlags,
    /// 0x12 Peripheral Connection Interval Range.
    PeripheralConnectionIntervalRange,
    /// 0x14 List of 16-bit Service Solicitation UUIDs.
    SolicitationUuids16,
    /// 0x15 List of 128-bit Service Solicitation UUIDs.
    SolicitationUuids128,
    /// 0x16 Service Data - 16-bit UUID.
    ServiceData16,
    /// 0x17 Public Target Address.
    PublicTargetAddress,
    /// 0x18 Random Target Address.
    RandomTargetAddress,
    /// 0x19 Appearance.
    Appearance,
    /// 0x1A Advertising Interval.
    AdvertisingInterval,
    /// 0x1B LE Bluetooth Device Address.
    LeDeviceAddress,
    /// 0x1C LE Role.
    LeRole,
    /// 0x1D Simple Pairing Hash C-256 (out-of-band pairing data).
    SimplePairingHashC256,
    /// 0x1E Simple Pairing Randomizer R-256 (out-of-band pairing data).
    SimplePairingRandomizerR256,
    /// 0x1F List of 32-bit Service Solicitation UUIDs.
    SolicitationUuids32,
    /// 0x20 Service Data - 32-bit UUID.
    ServiceData32,
    /// 0x21 Service Data - 128-bit UUID.
    ServiceData128,
    /// 0x22 LE Secure Connections Confirmation Value (out-of-band pairing data).
    LeScConfirmationValue,
    /// 0x23 LE Secure Connections Random Value (out-of-band pairing data).
    LeScRandomValue,
    /// 0x24 URI.
    Uri,
    /// 0x27 LE Supported Features.
    LeSupportedFeatures,
    /// 0x2D Broadcast_Code (out-of-band use for broadcast isochronous streams).
    BroadcastCode,
    /// 0x2E Resolvable Set Identifier.
    ResolvableSetIdentifier,
    /// 0x30 Broadcast_Name.
    BroadcastName,
    /// 0x31 Encrypted Advertising Data.
    EncryptedData,
    /// 0xFF Manufacturer Specific Data (CSS Part A §1.4).
    ManufacturerSpecificData,
    /// Any code point without a named variant (reserved or not modelled).
    Unknown(u8),
}

impl AdType {
    /// Maps a raw AD type octet to an [`AdType`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0x01 => Self::Flags,
            0x02 => Self::IncompleteUuids16,
            0x03 => Self::CompleteUuids16,
            0x04 => Self::IncompleteUuids32,
            0x05 => Self::CompleteUuids32,
            0x06 => Self::IncompleteUuids128,
            0x07 => Self::CompleteUuids128,
            0x08 => Self::ShortenedLocalName,
            0x09 => Self::CompleteLocalName,
            0x0A => Self::TxPowerLevel,
            0x0D => Self::ClassOfDevice,
            0x0E => Self::SimplePairingHashC192,
            0x0F => Self::SimplePairingRandomizerR192,
            0x10 => Self::SecurityManagerTkValue,
            0x11 => Self::SecurityManagerOobFlags,
            0x12 => Self::PeripheralConnectionIntervalRange,
            0x14 => Self::SolicitationUuids16,
            0x15 => Self::SolicitationUuids128,
            0x16 => Self::ServiceData16,
            0x17 => Self::PublicTargetAddress,
            0x18 => Self::RandomTargetAddress,
            0x19 => Self::Appearance,
            0x1A => Self::AdvertisingInterval,
            0x1B => Self::LeDeviceAddress,
            0x1C => Self::LeRole,
            0x1D => Self::SimplePairingHashC256,
            0x1E => Self::SimplePairingRandomizerR256,
            0x1F => Self::SolicitationUuids32,
            0x20 => Self::ServiceData32,
            0x21 => Self::ServiceData128,
            0x22 => Self::LeScConfirmationValue,
            0x23 => Self::LeScRandomValue,
            0x24 => Self::Uri,
            0x27 => Self::LeSupportedFeatures,
            0x2D => Self::BroadcastCode,
            0x2E => Self::ResolvableSetIdentifier,
            0x30 => Self::BroadcastName,
            0x31 => Self::EncryptedData,
            0xFF => Self::ManufacturerSpecificData,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw AD type octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Flags => 0x01,
            Self::IncompleteUuids16 => 0x02,
            Self::CompleteUuids16 => 0x03,
            Self::IncompleteUuids32 => 0x04,
            Self::CompleteUuids32 => 0x05,
            Self::IncompleteUuids128 => 0x06,
            Self::CompleteUuids128 => 0x07,
            Self::ShortenedLocalName => 0x08,
            Self::CompleteLocalName => 0x09,
            Self::TxPowerLevel => 0x0A,
            Self::ClassOfDevice => 0x0D,
            Self::SimplePairingHashC192 => 0x0E,
            Self::SimplePairingRandomizerR192 => 0x0F,
            Self::SecurityManagerTkValue => 0x10,
            Self::SecurityManagerOobFlags => 0x11,
            Self::PeripheralConnectionIntervalRange => 0x12,
            Self::SolicitationUuids16 => 0x14,
            Self::SolicitationUuids128 => 0x15,
            Self::ServiceData16 => 0x16,
            Self::PublicTargetAddress => 0x17,
            Self::RandomTargetAddress => 0x18,
            Self::Appearance => 0x19,
            Self::AdvertisingInterval => 0x1A,
            Self::LeDeviceAddress => 0x1B,
            Self::LeRole => 0x1C,
            Self::SimplePairingHashC256 => 0x1D,
            Self::SimplePairingRandomizerR256 => 0x1E,
            Self::SolicitationUuids32 => 0x1F,
            Self::ServiceData32 => 0x20,
            Self::ServiceData128 => 0x21,
            Self::LeScConfirmationValue => 0x22,
            Self::LeScRandomValue => 0x23,
            Self::Uri => 0x24,
            Self::LeSupportedFeatures => 0x27,
            Self::BroadcastCode => 0x2D,
            Self::ResolvableSetIdentifier => 0x2E,
            Self::BroadcastName => 0x30,
            Self::EncryptedData => 0x31,
            Self::ManufacturerSpecificData => 0xFF,
            Self::Unknown(other) => other,
        }
    }

    /// `true` for data types that carry pairing or broadcast-encryption secrets
    /// normally exchanged only out of band (Security Manager TK value, Simple
    /// Pairing hash/randomizer, LE Secure Connections confirmation/random
    /// values, Broadcast_Code). Their content is redacted from `Debug` output.
    #[must_use]
    pub const fn is_oob_secret(self) -> bool {
        matches!(
            self,
            Self::SimplePairingHashC192
                | Self::SimplePairingRandomizerR192
                | Self::SecurityManagerTkValue
                | Self::SimplePairingHashC256
                | Self::SimplePairingRandomizerR256
                | Self::LeScConfirmationValue
                | Self::LeScRandomValue
                | Self::BroadcastCode
        )
    }

    /// Element width in octets for UUID list types, `None` for other types.
    #[must_use]
    pub const fn uuid_list_width(self) -> Option<usize> {
        match self {
            Self::IncompleteUuids16 | Self::CompleteUuids16 | Self::SolicitationUuids16 => Some(2),
            Self::IncompleteUuids32 | Self::CompleteUuids32 | Self::SolicitationUuids32 => Some(4),
            Self::IncompleteUuids128 | Self::CompleteUuids128 | Self::SolicitationUuids128 => {
                Some(16)
            }
            _ => None,
        }
    }
}

impl From<u8> for AdType {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<AdType> for u8 {
    fn from(value: AdType) -> Self {
        value.to_u8()
    }
}

impl fmt::Display for AdType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AD type 0x{:02X}", self.to_u8())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_octets() {
        for v in 0u8..=255 {
            assert_eq!(AdType::from_u8(v).to_u8(), v);
        }
    }

    #[test]
    fn unknown_only_for_unmodelled() {
        for v in 0u8..=255 {
            if let AdType::Unknown(x) = AdType::from_u8(v) {
                assert_eq!(x, v);
            }
        }
        assert_eq!(AdType::from_u8(0x00), AdType::Unknown(0x00));
        assert_eq!(AdType::from_u8(0x13), AdType::Unknown(0x13));
        assert_eq!(AdType::from_u8(0xFF), AdType::ManufacturerSpecificData);
    }

    #[test]
    fn uuid_widths() {
        assert_eq!(AdType::CompleteUuids16.uuid_list_width(), Some(2));
        assert_eq!(AdType::SolicitationUuids32.uuid_list_width(), Some(4));
        assert_eq!(AdType::IncompleteUuids128.uuid_list_width(), Some(16));
        assert_eq!(AdType::Flags.uuid_list_width(), None);
    }

    #[test]
    fn oob_secret_types() {
        assert!(AdType::SecurityManagerTkValue.is_oob_secret());
        assert!(AdType::BroadcastCode.is_oob_secret());
        assert!(!AdType::Flags.is_oob_secret());
        assert!(!AdType::Unknown(0x0E).is_oob_secret());
    }
}
