//! Partition type and subtype code points.
//!
//! Values from the ESP-IDF Partition Tables guide (ESP32-S3, stable) and
//! `gen_esp32part.py` (release/v5.3), checked 2026-12-19. Unknown values are preserved.

use core::fmt;

/// Partition type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PartitionType {
    /// `app` (0x00).
    App,
    /// `data` (0x01).
    Data,
    /// `bootloader` (0x02).
    Bootloader,
    /// `partition_table` (0x03).
    PartitionTable,
    /// Application-defined type (0x40..=0xFE).
    Custom(u8),
    /// Reserved or unassigned type (0x04..=0x3F, 0xFF).
    Unknown(u8),
}

impl PartitionType {
    /// Maps a raw type byte. Never fails.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::App,
            0x01 => Self::Data,
            0x02 => Self::Bootloader,
            0x03 => Self::PartitionTable,
            0x40..=0xFE => Self::Custom(raw),
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw type byte.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::App => 0x00,
            Self::Data => 0x01,
            Self::Bootloader => 0x02,
            Self::PartitionTable => 0x03,
            Self::Custom(raw) | Self::Unknown(raw) => raw,
        }
    }
}

impl fmt::Display for PartitionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::App => f.write_str("app"),
            Self::Data => f.write_str("data"),
            Self::Bootloader => f.write_str("bootloader"),
            Self::PartitionTable => f.write_str("partition_table"),
            Self::Custom(raw) => write!(f, "custom(0x{raw:02x})"),
            Self::Unknown(raw) => write!(f, "unknown(0x{raw:02x})"),
        }
    }
}

/// Subtypes of [`PartitionType::App`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AppSubtype {
    /// `factory` (0x00).
    Factory,
    /// `ota_N` (0x10 + N); the payload is the slot number N in `0..=15`.
    Ota(u8),
    /// `test` (0x20).
    Test,
    /// Unassigned app subtype.
    Unknown(u8),
}

/// Subtypes of [`PartitionType::Data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DataSubtype {
    /// `ota` (0x00), the OTA selection data ("otadata").
    Ota,
    /// `phy` (0x01).
    Phy,
    /// `nvs` (0x02).
    Nvs,
    /// `coredump` (0x03).
    Coredump,
    /// `nvs_keys` (0x04).
    NvsKeys,
    /// `efuse` (0x05), virtual eFuse emulation.
    Efuse,
    /// `undefined` (0x06).
    Undefined,
    /// `esphttpd` (0x80).
    EspHttpd,
    /// `fat` (0x81).
    Fat,
    /// `spiffs` (0x82).
    Spiffs,
    /// `littlefs` (0x83).
    LittleFs,
    /// Unassigned data subtype.
    Unknown(u8),
}

/// Subtypes of [`PartitionType::Bootloader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BootloaderSubtype {
    /// `primary` (0x00).
    Primary,
    /// `ota` (0x01).
    Ota,
    /// `recovery` (0x02).
    Recovery,
    /// Unassigned subtype.
    Unknown(u8),
}

/// Subtypes of [`PartitionType::PartitionTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PartitionTableSubtype {
    /// `primary` (0x00).
    Primary,
    /// `ota` (0x01).
    Ota,
    /// Unassigned subtype.
    Unknown(u8),
}

/// A subtype interpreted in the context of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Subtype {
    /// Subtype of an app partition.
    App(AppSubtype),
    /// Subtype of a data partition.
    Data(DataSubtype),
    /// Subtype of a bootloader partition.
    Bootloader(BootloaderSubtype),
    /// Subtype of a partition-table partition.
    PartitionTable(PartitionTableSubtype),
    /// Subtype of a custom or unknown type (no ESP-IDF meaning).
    Raw(u8),
}

/// First `ota_N` app subtype value.
const OTA_APP_BASE: u8 = 0x10;
/// Number of OTA app slots.
pub const OTA_APP_SLOTS: u8 = 16;

impl Subtype {
    /// Interprets a raw subtype byte for the given type. Never fails.
    #[must_use]
    pub const fn from_raw(ptype: PartitionType, raw: u8) -> Self {
        match ptype {
            PartitionType::App => Self::App(match raw {
                0x00 => AppSubtype::Factory,
                0x10..=0x1F => AppSubtype::Ota(raw - OTA_APP_BASE),
                0x20 => AppSubtype::Test,
                other => AppSubtype::Unknown(other),
            }),
            PartitionType::Data => Self::Data(match raw {
                0x00 => DataSubtype::Ota,
                0x01 => DataSubtype::Phy,
                0x02 => DataSubtype::Nvs,
                0x03 => DataSubtype::Coredump,
                0x04 => DataSubtype::NvsKeys,
                0x05 => DataSubtype::Efuse,
                0x06 => DataSubtype::Undefined,
                0x80 => DataSubtype::EspHttpd,
                0x81 => DataSubtype::Fat,
                0x82 => DataSubtype::Spiffs,
                0x83 => DataSubtype::LittleFs,
                other => DataSubtype::Unknown(other),
            }),
            PartitionType::Bootloader => Self::Bootloader(match raw {
                0x00 => BootloaderSubtype::Primary,
                0x01 => BootloaderSubtype::Ota,
                0x02 => BootloaderSubtype::Recovery,
                other => BootloaderSubtype::Unknown(other),
            }),
            PartitionType::PartitionTable => Self::PartitionTable(match raw {
                0x00 => PartitionTableSubtype::Primary,
                0x01 => PartitionTableSubtype::Ota,
                other => PartitionTableSubtype::Unknown(other),
            }),
            PartitionType::Custom(_) | PartitionType::Unknown(_) => Self::Raw(raw),
        }
    }

    /// Returns the raw subtype byte.
    ///
    /// For values not produced by [`Subtype::from_raw`] (for example `AppSubtype::Ota(16)`
    /// built by hand) the result wraps within `u8`.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::App(a) => match a {
                AppSubtype::Factory => 0x00,
                AppSubtype::Ota(n) => OTA_APP_BASE.wrapping_add(n),
                AppSubtype::Test => 0x20,
                AppSubtype::Unknown(raw) => raw,
            },
            Self::Data(d) => match d {
                DataSubtype::Ota => 0x00,
                DataSubtype::Phy => 0x01,
                DataSubtype::Nvs => 0x02,
                DataSubtype::Coredump => 0x03,
                DataSubtype::NvsKeys => 0x04,
                DataSubtype::Efuse => 0x05,
                DataSubtype::Undefined => 0x06,
                DataSubtype::EspHttpd => 0x80,
                DataSubtype::Fat => 0x81,
                DataSubtype::Spiffs => 0x82,
                DataSubtype::LittleFs => 0x83,
                DataSubtype::Unknown(raw) => raw,
            },
            Self::Bootloader(b) => match b {
                BootloaderSubtype::Primary => 0x00,
                BootloaderSubtype::Ota => 0x01,
                BootloaderSubtype::Recovery => 0x02,
                BootloaderSubtype::Unknown(raw) => raw,
            },
            Self::PartitionTable(p) => match p {
                PartitionTableSubtype::Primary => 0x00,
                PartitionTableSubtype::Ota => 0x01,
                PartitionTableSubtype::Unknown(raw) => raw,
            },
            Self::Raw(raw) => raw,
        }
    }

    /// `true` when the subtype is an `Unknown` value of a known type.
    #[must_use]
    pub const fn is_unknown(self) -> bool {
        matches!(
            self,
            Self::App(AppSubtype::Unknown(_))
                | Self::Data(DataSubtype::Unknown(_))
                | Self::Bootloader(BootloaderSubtype::Unknown(_))
                | Self::PartitionTable(PartitionTableSubtype::Unknown(_))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_round_trip_and_classes() {
        for raw in 0..=u8::MAX {
            assert_eq!(PartitionType::from_raw(raw).to_raw(), raw);
        }
        assert_eq!(PartitionType::from_raw(0x3F), PartitionType::Unknown(0x3F));
        assert_eq!(PartitionType::from_raw(0x40), PartitionType::Custom(0x40));
        assert_eq!(PartitionType::from_raw(0xFE), PartitionType::Custom(0xFE));
        assert_eq!(PartitionType::from_raw(0xFF), PartitionType::Unknown(0xFF));
    }

    #[test]
    fn subtype_round_trip_for_every_type() {
        for t in 0..=u8::MAX {
            let ptype = PartitionType::from_raw(t);
            for raw in 0..=u8::MAX {
                assert_eq!(Subtype::from_raw(ptype, raw).to_raw(), raw);
            }
        }
    }

    #[test]
    fn ota_slots() {
        assert_eq!(Subtype::from_raw(PartitionType::App, 0x10), Subtype::App(AppSubtype::Ota(0)));
        assert_eq!(Subtype::from_raw(PartitionType::App, 0x1F), Subtype::App(AppSubtype::Ota(15)));
        assert_eq!(Subtype::from_raw(PartitionType::App, 0x20), Subtype::App(AppSubtype::Test));
        assert_eq!(
            Subtype::from_raw(PartitionType::App, 0x21),
            Subtype::App(AppSubtype::Unknown(0x21))
        );
        assert!(Subtype::from_raw(PartitionType::App, 0x21).is_unknown());
        assert!(!Subtype::from_raw(PartitionType::Custom(0x40), 0x21).is_unknown());
    }
}
