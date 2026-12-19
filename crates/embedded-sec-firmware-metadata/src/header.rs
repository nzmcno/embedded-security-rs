//! The 24-byte ESP application image header (`esp_image_header_t`).
//!
//! Layout (little-endian, packed), paraphrased from the ESP-IDF "App Image Format"
//! guide and the Apache-2.0 header `esp_app_format.h`:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | magic `0xE9` |
//! | 1 | 1 | segment count (at most 16) |
//! | 2 | 1 | SPI flash mode |
//! | 3 | 1 | low nibble: SPI speed, high nibble: flash size |
//! | 4 | 4 | entry address |
//! | 8 | 1 | WP pin (`0xEE` = disabled) |
//! | 9 | 3 | SPI pin drive settings |
//! | 12 | 2 | chip id |
//! | 14 | 1 | legacy minimum chip revision |
//! | 15 | 2 | minimum chip revision, `major * 100 + minor` |
//! | 17 | 2 | maximum chip revision, `major * 100 + minor` |
//! | 19 | 4 | reserved |
//! | 23 | 1 | `hash_appended` |

use core::fmt;

use crate::Error;

/// First byte of every ESP application image.
pub const IMAGE_MAGIC: u8 = 0xE9;
/// Size of the image header in bytes.
pub const HEADER_LEN: usize = 24;
/// Maximum number of segments an image may declare (`ESP_IMAGE_MAX_SEGMENTS`).
pub const MAX_SEGMENTS: usize = 16;

/// Chip identifier stored in the image header (`esp_chip_id_t`).
///
/// Values from `esp_app_format.h` (ESP-IDF master, checked 2026-12-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChipId {
    /// ESP32 (`0x0000`).
    Esp32,
    /// ESP32-S2 (`0x0002`).
    Esp32S2,
    /// ESP32-C3 (`0x0005`).
    Esp32C3,
    /// ESP32-S3 (`0x0009`).
    Esp32S3,
    /// ESP32-C2 (`0x000C`).
    Esp32C2,
    /// ESP32-C6 (`0x000D`).
    Esp32C6,
    /// ESP32-H2 (`0x0010`).
    Esp32H2,
    /// ESP32-P4 (`0x0012`).
    Esp32P4,
    /// ESP32-C61 (`0x0014`).
    Esp32C61,
    /// ESP32-C5 (`0x0017`).
    Esp32C5,
    /// ESP32-H21 (`0x0019`).
    Esp32H21,
    /// ESP32-H4 (`0x001C`).
    Esp32H4,
    /// ESP32-S31 (`0x0020`).
    Esp32S31,
    /// `ESP_CHIP_ID_INVALID` (`0xFFFF`).
    Invalid,
    /// A value not assigned in the consulted header.
    Unknown(u16),
}

impl ChipId {
    /// Maps a raw header value to a chip id. Never fails.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            0x0000 => Self::Esp32,
            0x0002 => Self::Esp32S2,
            0x0005 => Self::Esp32C3,
            0x0009 => Self::Esp32S3,
            0x000C => Self::Esp32C2,
            0x000D => Self::Esp32C6,
            0x0010 => Self::Esp32H2,
            0x0012 => Self::Esp32P4,
            0x0014 => Self::Esp32C61,
            0x0017 => Self::Esp32C5,
            0x0019 => Self::Esp32H21,
            0x001C => Self::Esp32H4,
            0x0020 => Self::Esp32S31,
            0xFFFF => Self::Invalid,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw header value.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::Esp32 => 0x0000,
            Self::Esp32S2 => 0x0002,
            Self::Esp32C3 => 0x0005,
            Self::Esp32S3 => 0x0009,
            Self::Esp32C2 => 0x000C,
            Self::Esp32C6 => 0x000D,
            Self::Esp32H2 => 0x0010,
            Self::Esp32P4 => 0x0012,
            Self::Esp32C61 => 0x0014,
            Self::Esp32C5 => 0x0017,
            Self::Esp32H21 => 0x0019,
            Self::Esp32H4 => 0x001C,
            Self::Esp32S31 => 0x0020,
            Self::Invalid => 0xFFFF,
            Self::Unknown(raw) => raw,
        }
    }

    /// `true` for an assigned chip (not [`ChipId::Invalid`] or [`ChipId::Unknown`]).
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Invalid | Self::Unknown(_))
    }
}

/// SPI flash read mode (`esp_image_spi_mode_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SpiMode {
    /// QIO (0).
    Qio,
    /// QOUT (1).
    Qout,
    /// DIO (2).
    Dio,
    /// DOUT (3).
    Dout,
    /// FAST_READ (4).
    FastRead,
    /// SLOW_READ (5).
    SlowRead,
    /// Unassigned value.
    Unknown(u8),
}

impl SpiMode {
    /// Maps a raw header byte. Never fails.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Qio,
            1 => Self::Qout,
            2 => Self::Dio,
            3 => Self::Dout,
            4 => Self::FastRead,
            5 => Self::SlowRead,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw header byte.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Qio => 0,
            Self::Qout => 1,
            Self::Dio => 2,
            Self::Dout => 3,
            Self::FastRead => 4,
            Self::SlowRead => 5,
            Self::Unknown(raw) => raw,
        }
    }
}

/// SPI flash clock divider (`esp_image_spi_freq_t`), low nibble of header byte 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SpiSpeed {
    /// Clock source divided by 2 (0).
    Div2,
    /// Clock source divided by 3 (1).
    Div3,
    /// Clock source divided by 4 (2).
    Div4,
    /// Clock source undivided (0xF).
    Div1,
    /// Unassigned nibble value.
    Unknown(u8),
}

impl SpiSpeed {
    /// Maps a raw nibble (only the low four bits are used). Never fails.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0F {
            0x0 => Self::Div2,
            0x1 => Self::Div3,
            0x2 => Self::Div4,
            0xF => Self::Div1,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw nibble.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Div2 => 0x0,
            Self::Div3 => 0x1,
            Self::Div4 => 0x2,
            Self::Div1 => 0xF,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Declared flash chip size (`esp_image_flash_size_t`), high nibble of header byte 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlashSize {
    /// 1 MB (0).
    Mb1,
    /// 2 MB (1).
    Mb2,
    /// 4 MB (2).
    Mb4,
    /// 8 MB (3).
    Mb8,
    /// 16 MB (4).
    Mb16,
    /// 32 MB (5).
    Mb32,
    /// 64 MB (6).
    Mb64,
    /// 128 MB (7).
    Mb128,
    /// Unassigned nibble value (8 is the `ESP_IMAGE_FLASH_SIZE_MAX` sentinel).
    Unknown(u8),
}

impl FlashSize {
    /// Maps a raw nibble (only the low four bits are used). Never fails.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0F {
            0 => Self::Mb1,
            1 => Self::Mb2,
            2 => Self::Mb4,
            3 => Self::Mb8,
            4 => Self::Mb16,
            5 => Self::Mb32,
            6 => Self::Mb64,
            7 => Self::Mb128,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw nibble.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Mb1 => 0,
            Self::Mb2 => 1,
            Self::Mb4 => 2,
            Self::Mb8 => 3,
            Self::Mb16 => 4,
            Self::Mb32 => 5,
            Self::Mb64 => 6,
            Self::Mb128 => 7,
            Self::Unknown(raw) => raw,
        }
    }

    /// Size in bytes (1 MB = 1 MiB = `0x10_0000`), or `None` for unknown values.
    #[must_use]
    pub const fn size_bytes(self) -> Option<u32> {
        match self {
            Self::Mb1 => Some(0x0010_0000),
            Self::Mb2 => Some(0x0020_0000),
            Self::Mb4 => Some(0x0040_0000),
            Self::Mb8 => Some(0x0080_0000),
            Self::Mb16 => Some(0x0100_0000),
            Self::Mb32 => Some(0x0200_0000),
            Self::Mb64 => Some(0x0400_0000),
            Self::Mb128 => Some(0x0800_0000),
            Self::Unknown(_) => None,
        }
    }
}

/// A chip revision in ESP-IDF's "full" encoding, `major * 100 + minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChipRevision {
    /// Major revision.
    pub major: u16,
    /// Minor revision (0..=99).
    pub minor: u16,
}

impl ChipRevision {
    /// Splits a `major * 100 + minor` value.
    #[must_use]
    pub const fn from_full(full: u16) -> Self {
        Self {
            major: full / 100,
            minor: full % 100,
        }
    }
}

impl fmt::Display for ChipRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}", self.major, self.minor)
    }
}

/// Decoded image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ImageHeader {
    /// Number of segments that follow the header (validated `<= 16`).
    pub segment_count: u8,
    /// SPI flash mode.
    pub spi_mode: SpiMode,
    /// SPI flash clock divider.
    pub spi_speed: SpiSpeed,
    /// Declared flash size.
    pub flash_size: FlashSize,
    /// Entry point address.
    pub entry_addr: u32,
    /// WP pin used by the ROM loader when SPI pins come from eFuse (`0xEE` = disabled).
    pub wp_pin: u8,
    /// Drive settings for the SPI flash pins.
    pub spi_pin_drv: [u8; 3],
    /// Target chip.
    pub chip_id: ChipId,
    /// Legacy minimum chip revision byte (superseded by `min_chip_rev_full`).
    pub min_chip_rev_legacy: u8,
    /// Minimum supported chip revision, `major * 100 + minor`.
    pub min_chip_rev_full: u16,
    /// Maximum supported chip revision, `major * 100 + minor`.
    pub max_chip_rev_full: u16,
    /// Reserved bytes (expected zero, not checked).
    pub reserved: [u8; 4],
    /// Raw `hash_appended` byte; ESP-IDF treats any non-zero value as "hash present".
    pub hash_appended: u8,
}

impl ImageHeader {
    /// Decodes the header from the start of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedHeader`], [`Error::InvalidMagic`] or [`Error::TooManySegments`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let Some(h) = bytes.first_chunk::<HEADER_LEN>() else {
            return Err(Error::TruncatedHeader);
        };
        if h[0] != IMAGE_MAGIC {
            return Err(Error::InvalidMagic(h[0]));
        }
        let segment_count = h[1];
        if usize::from(segment_count) > MAX_SEGMENTS {
            return Err(Error::TooManySegments(segment_count));
        }
        Ok(Self {
            segment_count,
            spi_mode: SpiMode::from_raw(h[2]),
            spi_speed: SpiSpeed::from_raw(h[3] & 0x0F),
            flash_size: FlashSize::from_raw(h[3] >> 4),
            entry_addr: u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
            wp_pin: h[8],
            spi_pin_drv: [h[9], h[10], h[11]],
            chip_id: ChipId::from_raw(u16::from_le_bytes([h[12], h[13]])),
            min_chip_rev_legacy: h[14],
            min_chip_rev_full: u16::from_le_bytes([h[15], h[16]]),
            max_chip_rev_full: u16::from_le_bytes([h[17], h[18]]),
            reserved: [h[19], h[20], h[21], h[22]],
            hash_appended: h[23],
        })
    }

    /// `true` when a SHA-256 simple hash follows the checksum block.
    #[must_use]
    pub const fn has_appended_hash(&self) -> bool {
        self.hash_appended != 0
    }

    /// Minimum chip revision as major/minor.
    #[must_use]
    pub const fn min_chip_revision(&self) -> ChipRevision {
        ChipRevision::from_full(self.min_chip_rev_full)
    }

    /// Maximum chip revision as major/minor.
    #[must_use]
    pub const fn max_chip_revision(&self) -> ChipRevision {
        ChipRevision::from_full(self.max_chip_rev_full)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes() -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0] = IMAGE_MAGIC;
        h[1] = 3;
        h[2] = 2; // DIO
        h[3] = (2 << 4) | 0x0F; // 4 MB, DIV_1
        h[4..8].copy_from_slice(&0x4037_5A1Cu32.to_le_bytes());
        h[8] = 0xEE;
        h[12..14].copy_from_slice(&9u16.to_le_bytes());
        h[15..17].copy_from_slice(&0u16.to_le_bytes());
        h[17..19].copy_from_slice(&99u16.to_le_bytes());
        h[23] = 1;
        h
    }

    #[test]
    fn parses_all_fields() {
        let h = ImageHeader::parse(&header_bytes()).unwrap();
        assert_eq!(h.segment_count, 3);
        assert_eq!(h.spi_mode, SpiMode::Dio);
        assert_eq!(h.spi_speed, SpiSpeed::Div1);
        assert_eq!(h.flash_size, FlashSize::Mb4);
        assert_eq!(h.flash_size.size_bytes(), Some(4 * 1024 * 1024));
        assert_eq!(h.entry_addr, 0x4037_5A1C);
        assert_eq!(h.wp_pin, 0xEE);
        assert_eq!(h.chip_id, ChipId::Esp32S3);
        assert_eq!(h.max_chip_revision(), ChipRevision { major: 0, minor: 99 });
        assert!(h.has_appended_hash());
    }

    #[test]
    fn rejects_short_and_bad_magic() {
        assert_eq!(ImageHeader::parse(&[]), Err(Error::TruncatedHeader));
        assert_eq!(
            ImageHeader::parse(&header_bytes()[..HEADER_LEN - 1]),
            Err(Error::TruncatedHeader)
        );
        let mut h = header_bytes();
        h[0] = 0xE8;
        assert_eq!(ImageHeader::parse(&h), Err(Error::InvalidMagic(0xE8)));
    }

    #[test]
    fn segment_count_boundary() {
        let mut h = header_bytes();
        h[1] = 16;
        assert!(ImageHeader::parse(&h).is_ok());
        h[1] = 17;
        assert_eq!(ImageHeader::parse(&h), Err(Error::TooManySegments(17)));
    }

    #[test]
    fn code_points_round_trip() {
        for raw in 0..=u16::MAX {
            assert_eq!(ChipId::from_raw(raw).to_raw(), raw);
        }
        for raw in 0..=u8::MAX {
            assert_eq!(SpiMode::from_raw(raw).to_raw(), raw);
        }
        for raw in 0..=0x0Fu8 {
            assert_eq!(SpiSpeed::from_raw(raw).to_raw(), raw);
            assert_eq!(FlashSize::from_raw(raw).to_raw(), raw);
        }
        assert_eq!(ChipId::from_raw(0x0042), ChipId::Unknown(0x0042));
        assert!(!ChipId::Invalid.is_known());
        assert_eq!(FlashSize::from_raw(8).size_bytes(), None);
    }

    #[test]
    fn chip_revision_split() {
        assert_eq!(ChipRevision::from_full(102), ChipRevision { major: 1, minor: 2 });
        assert_eq!(std::format!("{}", ChipRevision::from_full(3)), "v0.3");
    }
}
