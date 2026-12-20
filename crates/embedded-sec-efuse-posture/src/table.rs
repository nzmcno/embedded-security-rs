//! ESP32-S3 BLOCK0 field table, WR_DIS and RD_DIS bit mappings.
//!
//! # Provenance
//!
//! Every row is taken from ESP-IDF **v6.1.1**
//! (tag object `28569fea03f8059256af6cf37d2651b030382c06`, commit
//! `051e4c4eb20346e043cdd47bc388fde75ff8af63`),
//! `components/efuse/esp32s3/esp_efuse_table.csv` (Apache-2.0; raw file
//! SHA-256 `cdbede45a9fa5f21d0948723e27b07f493e437bae3e35ff40148f00b46c248a6`),
//! columns `field_name, efuse_block, bit_start, bit_count`. Only facts (names,
//! offsets, widths) are used; no code was copied.
//!
//! The CSV `bit_start` counts from bit 0 of BLOCK0. This crate stores BLOCK0
//! as six 32-bit words in register order (see [`Block0`](crate::Block0)), so a
//! CSV `bit_start` of `n` is word `n / 32`, bit `n % 32` (bit 0 = LSB). Each
//! row was cross-checked against the `*_S` shift constants in ESP-IDF
//! `components/soc/esp32s3/register/soc/efuse_reg.h` (same tag) and against
//! ESP32-S3 TRM v1.8 Table 5.3-1.

use core::fmt;

/// A BLOCK0 field decoded by this crate.
///
/// Only security-posture fields are listed; everything else in BLOCK0 is out
/// of scope (see the crate documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// `WR_DIS`: write-protection bits for other fields (32 bits).
    WrDis,
    /// `RD_DIS`: read-protection bits for BLOCK4..BLOCK10 (7 bits).
    RdDis,
    /// `DIS_DOWNLOAD_ICACHE`: ICache disabled in download mode.
    DisDownloadIcache,
    /// `DIS_DOWNLOAD_DCACHE`: DCache disabled in download mode.
    DisDownloadDcache,
    /// `DIS_FORCE_DOWNLOAD`: software-forced download mode disabled.
    DisForceDownload,
    /// `SOFT_DIS_JTAG`: JTAG soft-disabled when an odd number of bits is set (3 bits).
    SoftDisJtag,
    /// `DIS_PAD_JTAG` (alias `HARD_DIS_JTAG`): pad JTAG permanently disabled.
    DisPadJtag,
    /// `DIS_DOWNLOAD_MANUAL_ENCRYPT`: flash encryption disabled in download boot modes.
    DisDownloadManualEncrypt,
    /// `SPI_BOOT_CRYPT_CNT`: flash encryption enabled when an odd number of bits is set (3 bits).
    SpiBootCryptCnt,
    /// `SECURE_BOOT_KEY_REVOKE0`.
    SecureBootKeyRevoke0,
    /// `SECURE_BOOT_KEY_REVOKE1`.
    SecureBootKeyRevoke1,
    /// `SECURE_BOOT_KEY_REVOKE2`.
    SecureBootKeyRevoke2,
    /// `KEY_PURPOSE_0` (4 bits).
    KeyPurpose0,
    /// `KEY_PURPOSE_1` (4 bits).
    KeyPurpose1,
    /// `KEY_PURPOSE_2` (4 bits).
    KeyPurpose2,
    /// `KEY_PURPOSE_3` (4 bits).
    KeyPurpose3,
    /// `KEY_PURPOSE_4` (4 bits).
    KeyPurpose4,
    /// `KEY_PURPOSE_5` (4 bits).
    KeyPurpose5,
    /// `SECURE_BOOT_EN`.
    SecureBootEn,
    /// `SECURE_BOOT_AGGRESSIVE_REVOKE`.
    SecureBootAggressiveRevoke,
    /// `DIS_USB_JTAG`: USB Serial/JTAG switch to JTAG disabled.
    DisUsbJtag,
    /// `DIS_USB_SERIAL_JTAG` (alias `DIS_USB_DEVICE`): USB Serial/JTAG peripheral disabled.
    DisUsbSerialJtag,
    /// `STRAP_JTAG_SEL`: JTAG source selectable through a strapping GPIO.
    StrapJtagSel,
    /// `DIS_DOWNLOAD_MODE`: all download boot modes disabled.
    DisDownloadMode,
    /// `DIS_DIRECT_BOOT` (alias `DIS_LEGACY_SPI_BOOT`).
    DisDirectBoot,
    /// `DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE` (alias `DIS_USB_DOWNLOAD_MODE`).
    DisUsbSerialJtagDownloadMode,
    /// `ENABLE_SECURITY_DOWNLOAD`: secure (restricted) download mode.
    EnableSecurityDownload,
    /// `SECURE_VERSION`: anti-rollback counter (16 bits, thermometer code).
    SecureVersion,
    /// `DIS_USB_OTG_DOWNLOAD_MODE`.
    DisUsbOtgDownloadMode,
}

/// One row of the field table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FieldDef {
    /// Typed field identifier.
    pub field: Field,
    /// ESP-IDF CSV `field_name`.
    pub name: &'static str,
    /// Word index: 0 = `EFUSE_RD_WR_DIS_REG`, 1..=5 = `EFUSE_RD_REPEAT_DATA0..4_REG`.
    pub word: u8,
    /// Bit offset of the least significant bit inside `word` (0..=31).
    pub bit: u8,
    /// Width in bits (1..=32).
    pub width: u8,
}

impl FieldDef {
    const fn new(field: Field, name: &'static str, word: u8, bit: u8, width: u8) -> Self {
        Self {
            field,
            name,
            word,
            bit,
            width,
        }
    }

    /// Absolute bit position inside BLOCK0, i.e. the CSV `bit_start`.
    #[must_use]
    pub const fn bit_start(&self) -> u16 {
        // word <= 5 and bit <= 31 in the table; u16 cannot overflow for any u8 inputs
        // (255 * 32 + 255 = 8415).
        (self.word as u16) * 32 + (self.bit as u16)
    }
}

/// ESP32-S3 BLOCK0 security field table (ESP-IDF v6.1.1 CSV).
///
/// The comment on each row quotes the CSV `bit_start, bit_count` and the
/// resulting `word, bit`.
pub const ESP32S3_BLOCK0_FIELDS: &[FieldDef] = &[
    // CSV: WR_DIS, EFUSE_BLK0, 0, 32 -> word 0 bit 0 (EFUSE_RD_WR_DIS_REG)
    FieldDef::new(Field::WrDis, "WR_DIS", 0, 0, 32),
    // CSV: RD_DIS, EFUSE_BLK0, 32, 7 -> word 1 bit 0 (EFUSE_RD_DIS_S 0)
    FieldDef::new(Field::RdDis, "RD_DIS", 1, 0, 7),
    // CSV: DIS_DOWNLOAD_ICACHE, EFUSE_BLK0, 42, 1 -> word 1 bit 10
    FieldDef::new(Field::DisDownloadIcache, "DIS_DOWNLOAD_ICACHE", 1, 10, 1),
    // CSV: DIS_DOWNLOAD_DCACHE, EFUSE_BLK0, 43, 1 -> word 1 bit 11
    FieldDef::new(Field::DisDownloadDcache, "DIS_DOWNLOAD_DCACHE", 1, 11, 1),
    // CSV: DIS_FORCE_DOWNLOAD, EFUSE_BLK0, 44, 1 -> word 1 bit 12
    FieldDef::new(Field::DisForceDownload, "DIS_FORCE_DOWNLOAD", 1, 12, 1),
    // CSV: SOFT_DIS_JTAG, EFUSE_BLK0, 48, 3 -> word 1 bit 16
    FieldDef::new(Field::SoftDisJtag, "SOFT_DIS_JTAG", 1, 16, 3),
    // CSV: DIS_PAD_JTAG, EFUSE_BLK0, 51, 1 -> word 1 bit 19
    FieldDef::new(Field::DisPadJtag, "DIS_PAD_JTAG", 1, 19, 1),
    // CSV: DIS_DOWNLOAD_MANUAL_ENCRYPT, EFUSE_BLK0, 52, 1 -> word 1 bit 20
    FieldDef::new(
        Field::DisDownloadManualEncrypt,
        "DIS_DOWNLOAD_MANUAL_ENCRYPT",
        1,
        20,
        1,
    ),
    // CSV: SPI_BOOT_CRYPT_CNT, EFUSE_BLK0, 82, 3 -> word 2 bit 18
    FieldDef::new(Field::SpiBootCryptCnt, "SPI_BOOT_CRYPT_CNT", 2, 18, 3),
    // CSV: SECURE_BOOT_KEY_REVOKE0, EFUSE_BLK0, 85, 1 -> word 2 bit 21
    FieldDef::new(
        Field::SecureBootKeyRevoke0,
        "SECURE_BOOT_KEY_REVOKE0",
        2,
        21,
        1,
    ),
    // CSV: SECURE_BOOT_KEY_REVOKE1, EFUSE_BLK0, 86, 1 -> word 2 bit 22
    FieldDef::new(
        Field::SecureBootKeyRevoke1,
        "SECURE_BOOT_KEY_REVOKE1",
        2,
        22,
        1,
    ),
    // CSV: SECURE_BOOT_KEY_REVOKE2, EFUSE_BLK0, 87, 1 -> word 2 bit 23
    FieldDef::new(
        Field::SecureBootKeyRevoke2,
        "SECURE_BOOT_KEY_REVOKE2",
        2,
        23,
        1,
    ),
    // CSV: KEY_PURPOSE_0, EFUSE_BLK0, 88, 4 -> word 2 bit 24
    FieldDef::new(Field::KeyPurpose0, "KEY_PURPOSE_0", 2, 24, 4),
    // CSV: KEY_PURPOSE_1, EFUSE_BLK0, 92, 4 -> word 2 bit 28 (ends at word bit 31)
    FieldDef::new(Field::KeyPurpose1, "KEY_PURPOSE_1", 2, 28, 4),
    // CSV: KEY_PURPOSE_2, EFUSE_BLK0, 96, 4 -> word 3 bit 0
    FieldDef::new(Field::KeyPurpose2, "KEY_PURPOSE_2", 3, 0, 4),
    // CSV: KEY_PURPOSE_3, EFUSE_BLK0, 100, 4 -> word 3 bit 4
    FieldDef::new(Field::KeyPurpose3, "KEY_PURPOSE_3", 3, 4, 4),
    // CSV: KEY_PURPOSE_4, EFUSE_BLK0, 104, 4 -> word 3 bit 8
    FieldDef::new(Field::KeyPurpose4, "KEY_PURPOSE_4", 3, 8, 4),
    // CSV: KEY_PURPOSE_5, EFUSE_BLK0, 108, 4 -> word 3 bit 12
    FieldDef::new(Field::KeyPurpose5, "KEY_PURPOSE_5", 3, 12, 4),
    // CSV: SECURE_BOOT_EN, EFUSE_BLK0, 116, 1 -> word 3 bit 20
    FieldDef::new(Field::SecureBootEn, "SECURE_BOOT_EN", 3, 20, 1),
    // CSV: SECURE_BOOT_AGGRESSIVE_REVOKE, EFUSE_BLK0, 117, 1 -> word 3 bit 21
    FieldDef::new(
        Field::SecureBootAggressiveRevoke,
        "SECURE_BOOT_AGGRESSIVE_REVOKE",
        3,
        21,
        1,
    ),
    // CSV: DIS_USB_JTAG, EFUSE_BLK0, 118, 1 -> word 3 bit 22
    FieldDef::new(Field::DisUsbJtag, "DIS_USB_JTAG", 3, 22, 1),
    // CSV: DIS_USB_SERIAL_JTAG, EFUSE_BLK0, 119, 1 -> word 3 bit 23
    FieldDef::new(Field::DisUsbSerialJtag, "DIS_USB_SERIAL_JTAG", 3, 23, 1),
    // CSV: STRAP_JTAG_SEL, EFUSE_BLK0, 120, 1 -> word 3 bit 24
    FieldDef::new(Field::StrapJtagSel, "STRAP_JTAG_SEL", 3, 24, 1),
    // CSV: DIS_DOWNLOAD_MODE, EFUSE_BLK0, 128, 1 -> word 4 bit 0
    FieldDef::new(Field::DisDownloadMode, "DIS_DOWNLOAD_MODE", 4, 0, 1),
    // CSV: DIS_DIRECT_BOOT, EFUSE_BLK0, 129, 1 -> word 4 bit 1
    FieldDef::new(Field::DisDirectBoot, "DIS_DIRECT_BOOT", 4, 1, 1),
    // CSV: DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE, EFUSE_BLK0, 132, 1 -> word 4 bit 4
    FieldDef::new(
        Field::DisUsbSerialJtagDownloadMode,
        "DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE",
        4,
        4,
        1,
    ),
    // CSV: ENABLE_SECURITY_DOWNLOAD, EFUSE_BLK0, 133, 1 -> word 4 bit 5
    FieldDef::new(
        Field::EnableSecurityDownload,
        "ENABLE_SECURITY_DOWNLOAD",
        4,
        5,
        1,
    ),
    // CSV: SECURE_VERSION, EFUSE_BLK0, 142, 16 -> word 4 bit 14 (bits 14..=29)
    FieldDef::new(Field::SecureVersion, "SECURE_VERSION", 4, 14, 16),
    // CSV: DIS_USB_OTG_DOWNLOAD_MODE, EFUSE_BLK0, 159, 1 -> word 4 bit 31
    FieldDef::new(
        Field::DisUsbOtgDownloadMode,
        "DIS_USB_OTG_DOWNLOAD_MODE",
        4,
        31,
        1,
    ),
];

impl Field {
    /// The ESP32-S3 table row for this field.
    ///
    /// Always `Some` for the variants defined in this version (enforced by a
    /// unit test); `Option` keeps the lookup panic-free.
    #[must_use]
    pub fn esp32s3_def(self) -> Option<&'static FieldDef> {
        ESP32S3_BLOCK0_FIELDS.iter().find(|def| def.field == self)
    }

    /// ESP-IDF CSV field name, e.g. `"SPI_BOOT_CRYPT_CNT"`.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.esp32s3_def().map_or("UNKNOWN_FIELD", |def| def.name)
    }

    /// `KEY_PURPOSE_n` for key block `n` (0..=5).
    #[must_use]
    pub const fn key_purpose(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::KeyPurpose0),
            1 => Some(Self::KeyPurpose1),
            2 => Some(Self::KeyPurpose2),
            3 => Some(Self::KeyPurpose3),
            4 => Some(Self::KeyPurpose4),
            5 => Some(Self::KeyPurpose5),
            _ => None,
        }
    }

    /// `SECURE_BOOT_KEY_REVOKEs` for digest slot `s` (0..=2).
    #[must_use]
    pub const fn secure_boot_key_revoke(slot: u8) -> Option<Self> {
        match slot {
            0 => Some(Self::SecureBootKeyRevoke0),
            1 => Some(Self::SecureBootKeyRevoke1),
            2 => Some(Self::SecureBootKeyRevoke2),
            _ => None,
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A bit of the 32-bit `WR_DIS` field and what it write-protects.
///
/// Source: ESP-IDF v6.1.1 CSV rows `WR_DIS.<FIELD>, EFUSE_BLK0, <bit>, 1`
/// and ESP32-S3 TRM v1.8 Tables 5.3-1 / 5.3-3 ("Programming-Protection by
/// EFUSE_WR_DIS Bit Number"). Only bits relevant to security posture are named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum WrDisBit {
    /// Bit 0: `RD_DIS`.
    RdDis = 0,
    /// Bit 2: `DIS_ICACHE`, `DIS_DCACHE`, `DIS_DOWNLOAD_ICACHE`, `DIS_DOWNLOAD_DCACHE`,
    /// `DIS_FORCE_DOWNLOAD`, `DIS_USB_OTG`, `DIS_TWAI`, `DIS_APP_CPU`, `DIS_PAD_JTAG`,
    /// `DIS_DOWNLOAD_MANUAL_ENCRYPT`, `DIS_USB_JTAG`, `DIS_USB_SERIAL_JTAG`,
    /// `STRAP_JTAG_SEL`, `USB_PHY_SEL`.
    DisableFlagsGroup = 2,
    /// Bit 4: `SPI_BOOT_CRYPT_CNT`.
    SpiBootCryptCnt = 4,
    /// Bit 5: `SECURE_BOOT_KEY_REVOKE0`.
    SecureBootKeyRevoke0 = 5,
    /// Bit 6: `SECURE_BOOT_KEY_REVOKE1`.
    SecureBootKeyRevoke1 = 6,
    /// Bit 7: `SECURE_BOOT_KEY_REVOKE2`.
    SecureBootKeyRevoke2 = 7,
    /// Bit 8: `KEY_PURPOSE_0`.
    KeyPurpose0 = 8,
    /// Bit 9: `KEY_PURPOSE_1`.
    KeyPurpose1 = 9,
    /// Bit 10: `KEY_PURPOSE_2`.
    KeyPurpose2 = 10,
    /// Bit 11: `KEY_PURPOSE_3`.
    KeyPurpose3 = 11,
    /// Bit 12: `KEY_PURPOSE_4`.
    KeyPurpose4 = 12,
    /// Bit 13: `KEY_PURPOSE_5`.
    KeyPurpose5 = 13,
    /// Bit 15: `SECURE_BOOT_EN`.
    SecureBootEn = 15,
    /// Bit 16: `SECURE_BOOT_AGGRESSIVE_REVOKE`.
    SecureBootAggressiveRevoke = 16,
    /// Bit 18: `DIS_DOWNLOAD_MODE`, `DIS_DIRECT_BOOT`, `DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE`,
    /// `ENABLE_SECURITY_DOWNLOAD`, `SECURE_VERSION` and other boot configuration
    /// (`FLASH_TPUW`, `UART_PRINT_CONTROL`, flash ECC/type/page size, ...).
    BootConfigGroup = 18,
    /// Bit 19: `DIS_USB_OTG_DOWNLOAD_MODE` (and the wafer/block version check disables).
    UsbOtgDownloadGroup = 19,
    /// Bit 23: `BLOCK_KEY0` (eFuse BLOCK4).
    BlockKey0 = 23,
    /// Bit 24: `BLOCK_KEY1` (eFuse BLOCK5).
    BlockKey1 = 24,
    /// Bit 25: `BLOCK_KEY2` (eFuse BLOCK6).
    BlockKey2 = 25,
    /// Bit 26: `BLOCK_KEY3` (eFuse BLOCK7).
    BlockKey3 = 26,
    /// Bit 27: `BLOCK_KEY4` (eFuse BLOCK8).
    BlockKey4 = 27,
    /// Bit 28: `BLOCK_KEY5` (eFuse BLOCK9).
    BlockKey5 = 28,
    /// Bit 31: `SOFT_DIS_JTAG`.
    SoftDisJtag = 31,
}

impl WrDisBit {
    /// Bit number inside `WR_DIS` (0..=31).
    #[must_use]
    pub const fn bit(self) -> u8 {
        self as u8
    }

    /// Write-protection bit of `KEY_PURPOSE_n` (n = 0..=5).
    #[must_use]
    pub const fn key_purpose(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::KeyPurpose0),
            1 => Some(Self::KeyPurpose1),
            2 => Some(Self::KeyPurpose2),
            3 => Some(Self::KeyPurpose3),
            4 => Some(Self::KeyPurpose4),
            5 => Some(Self::KeyPurpose5),
            _ => None,
        }
    }

    /// Write-protection bit of key block `BLOCK_KEYn` (n = 0..=5).
    #[must_use]
    pub const fn block_key(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::BlockKey0),
            1 => Some(Self::BlockKey1),
            2 => Some(Self::BlockKey2),
            3 => Some(Self::BlockKey3),
            4 => Some(Self::BlockKey4),
            5 => Some(Self::BlockKey5),
            _ => None,
        }
    }

    /// Write-protection bit of `SECURE_BOOT_KEY_REVOKEs` (s = 0..=2).
    #[must_use]
    pub const fn secure_boot_key_revoke(slot: u8) -> Option<Self> {
        match slot {
            0 => Some(Self::SecureBootKeyRevoke0),
            1 => Some(Self::SecureBootKeyRevoke1),
            2 => Some(Self::SecureBootKeyRevoke2),
            _ => None,
        }
    }
}

/// Number of key blocks (`BLOCK_KEY0..5` = eFuse BLOCK4..BLOCK9).
pub const KEY_BLOCKS: usize = 6;

/// Number of Secure Boot v2 digest slots (`SECURE_BOOT_DIGEST0..2`).
///
/// ESP-IDF `soc_caps.h`: `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS 3`.
pub const DIGEST_SLOTS: u8 = 3;

/// `RD_DIS` bit that read-protects `BLOCK_SYS_DATA2` (eFuse BLOCK10).
///
/// `RD_DIS` bits 0..=5 protect `BLOCK_KEY0..5`; bit 6 protects BLOCK10
/// (CSV rows `RD_DIS.BLOCK_KEY0..5` at 32..37 and `RD_DIS.BLOCK_SYS_DATA2` at
/// 38; TRM v1.8 Table 5.3-3).
pub const RD_DIS_BLOCK_SYS_DATA2: u8 = 6;

/// First eFuse block number of the key blocks (`BLOCK_KEY0` = BLOCK4).
pub const FIRST_KEY_EFUSE_BLOCK: u8 = 4;

#[cfg(test)]
mod tests {
    use super::*;

    /// Exhaustive match: adding a `Field` variant without updating this
    /// function fails to compile, and the test below then checks the table.
    fn ordinal(field: Field) -> usize {
        match field {
            Field::WrDis => 0,
            Field::RdDis => 1,
            Field::DisDownloadIcache => 2,
            Field::DisDownloadDcache => 3,
            Field::DisForceDownload => 4,
            Field::SoftDisJtag => 5,
            Field::DisPadJtag => 6,
            Field::DisDownloadManualEncrypt => 7,
            Field::SpiBootCryptCnt => 8,
            Field::SecureBootKeyRevoke0 => 9,
            Field::SecureBootKeyRevoke1 => 10,
            Field::SecureBootKeyRevoke2 => 11,
            Field::KeyPurpose0 => 12,
            Field::KeyPurpose1 => 13,
            Field::KeyPurpose2 => 14,
            Field::KeyPurpose3 => 15,
            Field::KeyPurpose4 => 16,
            Field::KeyPurpose5 => 17,
            Field::SecureBootEn => 18,
            Field::SecureBootAggressiveRevoke => 19,
            Field::DisUsbJtag => 20,
            Field::DisUsbSerialJtag => 21,
            Field::StrapJtagSel => 22,
            Field::DisDownloadMode => 23,
            Field::DisDirectBoot => 24,
            Field::DisUsbSerialJtagDownloadMode => 25,
            Field::EnableSecurityDownload => 26,
            Field::SecureVersion => 27,
            Field::DisUsbOtgDownloadMode => 28,
        }
    }

    const FIELD_COUNT: usize = 29;

    #[test]
    fn every_field_has_exactly_one_row() {
        assert_eq!(ESP32S3_BLOCK0_FIELDS.len(), FIELD_COUNT);
        let mut seen = [false; FIELD_COUNT];
        for def in ESP32S3_BLOCK0_FIELDS {
            let i = ordinal(def.field);
            assert!(!seen[i], "duplicate row for {:?}", def.field);
            seen[i] = true;
            assert_eq!(def.field.esp32s3_def(), Some(def));
        }
        assert!(seen.iter().all(|s| *s));
    }

    #[test]
    fn rows_are_in_range_and_do_not_overlap() {
        let mut used = [0u32; 6];
        for def in ESP32S3_BLOCK0_FIELDS {
            assert!(def.word <= 5, "{}", def.name);
            assert!(def.bit <= 31, "{}", def.name);
            assert!((1..=32).contains(&def.width), "{}", def.name);
            let end = u32::from(def.bit_start()) + u32::from(def.width);
            assert!(end <= 192, "{} ends past BLOCK0", def.name);
            for i in 0..u32::from(def.width) {
                let abs = u32::from(def.bit_start()) + i;
                let (w, b) = ((abs / 32) as usize, abs % 32);
                assert_eq!(used[w] & (1 << b), 0, "{} overlaps another row", def.name);
                used[w] |= 1 << b;
            }
        }
    }

    /// Independent restatement of the CSV `bit_start, bit_count` column
    /// (ESP-IDF v6.1.1 `esp_efuse_table.csv`), checked against the word/bit
    /// representation of the table.
    #[test]
    fn rows_match_csv_bit_start() {
        let csv: [(&str, u16, u8); FIELD_COUNT] = [
            ("WR_DIS", 0, 32),
            ("RD_DIS", 32, 7),
            ("DIS_DOWNLOAD_ICACHE", 42, 1),
            ("DIS_DOWNLOAD_DCACHE", 43, 1),
            ("DIS_FORCE_DOWNLOAD", 44, 1),
            ("SOFT_DIS_JTAG", 48, 3),
            ("DIS_PAD_JTAG", 51, 1),
            ("DIS_DOWNLOAD_MANUAL_ENCRYPT", 52, 1),
            ("SPI_BOOT_CRYPT_CNT", 82, 3),
            ("SECURE_BOOT_KEY_REVOKE0", 85, 1),
            ("SECURE_BOOT_KEY_REVOKE1", 86, 1),
            ("SECURE_BOOT_KEY_REVOKE2", 87, 1),
            ("KEY_PURPOSE_0", 88, 4),
            ("KEY_PURPOSE_1", 92, 4),
            ("KEY_PURPOSE_2", 96, 4),
            ("KEY_PURPOSE_3", 100, 4),
            ("KEY_PURPOSE_4", 104, 4),
            ("KEY_PURPOSE_5", 108, 4),
            ("SECURE_BOOT_EN", 116, 1),
            ("SECURE_BOOT_AGGRESSIVE_REVOKE", 117, 1),
            ("DIS_USB_JTAG", 118, 1),
            ("DIS_USB_SERIAL_JTAG", 119, 1),
            ("STRAP_JTAG_SEL", 120, 1),
            ("DIS_DOWNLOAD_MODE", 128, 1),
            ("DIS_DIRECT_BOOT", 129, 1),
            ("DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE", 132, 1),
            ("ENABLE_SECURITY_DOWNLOAD", 133, 1),
            ("SECURE_VERSION", 142, 16),
            ("DIS_USB_OTG_DOWNLOAD_MODE", 159, 1),
        ];
        for (name, start, width) in csv {
            let def = ESP32S3_BLOCK0_FIELDS
                .iter()
                .find(|d| d.name == name)
                .expect("row present");
            assert_eq!(def.bit_start(), start, "{name}");
            assert_eq!(def.width, width, "{name}");
            assert_eq!(u16::from(def.word), start / 32, "{name}");
            assert_eq!(u16::from(def.bit), start % 32, "{name}");
        }
    }

    #[test]
    fn wr_dis_bits_match_csv() {
        // CSV rows WR_DIS.<FIELD>, EFUSE_BLK0, <bit>, 1 (ESP-IDF v6.1.1).
        let expected: [(WrDisBit, u8); 23] = [
            (WrDisBit::RdDis, 0),
            (WrDisBit::DisableFlagsGroup, 2),
            (WrDisBit::SpiBootCryptCnt, 4),
            (WrDisBit::SecureBootKeyRevoke0, 5),
            (WrDisBit::SecureBootKeyRevoke1, 6),
            (WrDisBit::SecureBootKeyRevoke2, 7),
            (WrDisBit::KeyPurpose0, 8),
            (WrDisBit::KeyPurpose1, 9),
            (WrDisBit::KeyPurpose2, 10),
            (WrDisBit::KeyPurpose3, 11),
            (WrDisBit::KeyPurpose4, 12),
            (WrDisBit::KeyPurpose5, 13),
            (WrDisBit::SecureBootEn, 15),
            (WrDisBit::SecureBootAggressiveRevoke, 16),
            (WrDisBit::BootConfigGroup, 18),
            (WrDisBit::UsbOtgDownloadGroup, 19),
            (WrDisBit::BlockKey0, 23),
            (WrDisBit::BlockKey1, 24),
            (WrDisBit::BlockKey2, 25),
            (WrDisBit::BlockKey3, 26),
            (WrDisBit::BlockKey4, 27),
            (WrDisBit::BlockKey5, 28),
            (WrDisBit::SoftDisJtag, 31),
        ];
        for (bit, n) in expected {
            assert_eq!(bit.bit(), n, "{bit:?}");
        }
    }

    #[test]
    fn index_helpers_cover_exact_ranges() {
        for i in 0..=255u8 {
            assert_eq!(WrDisBit::key_purpose(i).is_some(), i <= 5);
            assert_eq!(WrDisBit::block_key(i).is_some(), i <= 5);
            assert_eq!(Field::key_purpose(i).is_some(), i <= 5);
            assert_eq!(WrDisBit::secure_boot_key_revoke(i).is_some(), i <= 2);
            assert_eq!(Field::secure_boot_key_revoke(i).is_some(), i <= 2);
        }
        assert_eq!(WrDisBit::key_purpose(3), Some(WrDisBit::KeyPurpose3));
        assert_eq!(WrDisBit::block_key(5).map(WrDisBit::bit), Some(28));
        assert_eq!(Field::key_purpose(5), Some(Field::KeyPurpose5));
    }

    #[test]
    fn field_names_and_display() {
        use std::string::ToString;
        assert_eq!(Field::SpiBootCryptCnt.name(), "SPI_BOOT_CRYPT_CNT");
        assert_eq!(Field::DisPadJtag.to_string(), "DIS_PAD_JTAG");
    }
}
