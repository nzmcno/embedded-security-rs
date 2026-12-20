//! Synthetic, hand-derived BLOCK0 fixtures shared by the integration tests.
//!
//! Word order: [EFUSE_RD_WR_DIS_REG, EFUSE_RD_REPEAT_DATA0_REG .. _DATA4_REG].
//! CSV bit `n` = word `n / 32`, bit `n % 32` (ESP-IDF v6.1.1
//! `esp_efuse_table.csv`). No value here was read from a real device.
#![allow(dead_code)]

use embedded_sec_efuse_posture::{
    decode, Block0, Chip, Field, FindingCode, Findings, Posture, WrDisBit,
};

/// Factory-fresh chip: no eFuse bit programmed.
pub const FACTORY_FRESH: [u32; 6] = [0; 6];

/// Hardened release configuration with zero findings.
///
/// Word 0 (WR_DIS), bits set and why:
/// - 0  RD_DIS write-protected                         0x0000_0001
/// - 2  DIS_* / JTAG / manual-encrypt group protected  0x0000_0004
/// - 4  SPI_BOOT_CRYPT_CNT protected (release mode)    0x0000_0010
/// - 8  KEY_PURPOSE_0 protected                         0x0000_0100
/// - 9  KEY_PURPOSE_1 protected                         0x0000_0200
/// - 15 SECURE_BOOT_EN protected                        0x0000_8000
/// - 16 SECURE_BOOT_AGGRESSIVE_REVOKE protected         0x0001_0000
/// - 18 boot-config group protected                     0x0004_0000
/// - 19 DIS_USB_OTG_DOWNLOAD_MODE group protected       0x0008_0000
/// - 23 BLOCK_KEY0 protected                            0x0080_0000
/// - 24 BLOCK_KEY1 protected                            0x0100_0000
/// - 31 SOFT_DIS_JTAG protected                         0x8000_0000
///   sum = 0x818D_8315
///
/// Word 1 (REPEAT_DATA0, CSV 32..63):
/// - bit 0  RD_DIS bit 0 = BLOCK_KEY0 read-protected   0x0000_0001
/// - bit 10 DIS_DOWNLOAD_ICACHE (CSV 42)                0x0000_0400
/// - bit 11 DIS_DOWNLOAD_DCACHE (CSV 43)                0x0000_0800
/// - bit 12 DIS_FORCE_DOWNLOAD (CSV 44)                 0x0000_1000
/// - bit 19 DIS_PAD_JTAG (CSV 51)                       0x0008_0000
/// - bit 20 DIS_DOWNLOAD_MANUAL_ENCRYPT (CSV 52)        0x0010_0000
///   sum = 0x0018_1C01
///
/// Word 2 (REPEAT_DATA1, CSV 64..95):
/// - bits 18..20 SPI_BOOT_CRYPT_CNT = 0b001 (CSV 82)    0x0004_0000
/// - bit 22 SECURE_BOOT_KEY_REVOKE1 (unused slot 1)     0x0040_0000
/// - bit 23 SECURE_BOOT_KEY_REVOKE2 (unused slot 2)     0x0080_0000
/// - bits 24..27 KEY_PURPOSE_0 = 4 XTS_AES_128_KEY      0x0400_0000
/// - bits 28..31 KEY_PURPOSE_1 = 9 SECURE_BOOT_DIGEST0  0x9000_0000
///   sum = 0x94C4_0000
///
/// Word 3 (REPEAT_DATA2, CSV 96..127): KEY_PURPOSE_2..5 = 0 (USER);
/// - bit 20 SECURE_BOOT_EN (CSV 116)                    0x0010_0000
/// - bit 21 SECURE_BOOT_AGGRESSIVE_REVOKE (CSV 117)     0x0020_0000
/// - bit 22 DIS_USB_JTAG (CSV 118)                      0x0040_0000
///   sum = 0x0070_0000
///
/// Word 4 (REPEAT_DATA3, CSV 128..159):
/// - bit 1  DIS_DIRECT_BOOT (CSV 129)                   0x0000_0002
/// - bit 4  DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE (CSV 132) 0x0000_0010
/// - bit 5  ENABLE_SECURITY_DOWNLOAD (CSV 133)          0x0000_0020
/// - bits 14..15 SECURE_VERSION = 0b11 -> version 2     0x0000_C000
/// - bit 31 DIS_USB_OTG_DOWNLOAD_MODE (CSV 159)         0x8000_0000
///   sum = 0x8000_C032
///
/// Word 5: 0.
pub const HARDENED: [u32; 6] = [
    0x818D_8315,
    0x0018_1C01,
    0x94C4_0000,
    0x0070_0000,
    0x8000_C032,
    0x0000_0000,
];

/// Flash encryption in development mode, everything else mostly default.
///
/// - Word 0: WR_DIS bit 8 (KEY_PURPOSE_0) 0x100 + bit 23 (BLOCK_KEY0) 0x80_0000
///   = 0x0080_0100. WR_DIS bit 4 (SPI_BOOT_CRYPT_CNT) and bit 2 are clear.
/// - Word 1: RD_DIS bit 0 (0x1), DIS_DOWNLOAD_ICACHE bit 10 (0x400),
///   DIS_DOWNLOAD_DCACHE bit 11 (0x800), DIS_PAD_JTAG bit 19 (0x8_0000)
///   = 0x0008_0C01. DIS_DOWNLOAD_MANUAL_ENCRYPT (bit 20) clear.
/// - Word 2: SPI_BOOT_CRYPT_CNT = 0b001 (0x4_0000), KEY_PURPOSE_0 = 4
///   (0x0400_0000) = 0x0404_0000.
/// - Word 3: 0 (secure boot off, USB JTAG on).
/// - Word 4: DIS_DIRECT_BOOT bit 1 = 0x2 (download mode left enabled).
///
/// These are the bits the ESP-IDF FE guide says the bootloader sets in
/// development mode (DIS_DOWNLOAD_ICACHE/DCACHE, HARD_DIS_JTAG,
/// DIS_LEGACY_SPI_BOOT), without the release-mode additions.
pub const DEVELOPMENT: [u32; 6] = [
    0x0080_0100,
    0x0008_0C01,
    0x0404_0000,
    0x0000_0000,
    0x0000_0002,
    0x0000_0000,
];

pub fn posture(words: [u32; 6]) -> Posture {
    posture_of(Block0::from_words(words))
}

pub fn posture_of(block: Block0) -> Posture {
    decode(Chip::Esp32S3, &block).expect("ESP32-S3 decoding is total")
}

pub fn hardened() -> Block0 {
    Block0::from_words(HARDENED)
}

pub fn findings_of(block: Block0) -> Findings {
    posture_of(block).findings()
}

/// Sets or clears one WR_DIS bit.
pub fn set_wr_dis(block: Block0, bit: WrDisBit, on: bool) -> Block0 {
    let mask = 1u32 << bit.bit();
    let wr = block.get(Field::WrDis);
    block.with_field(Field::WrDis, if on { wr | mask } else { wr & !mask })
}

/// Sets or clears RD_DIS bit `index`.
pub fn set_rd_dis(block: Block0, index: u8, on: bool) -> Block0 {
    let mask = 1u32 << index;
    let rd = block.get(Field::RdDis);
    block.with_field(Field::RdDis, if on { rd | mask } else { rd & !mask })
}

/// Codes in emission order.
pub fn codes(findings: &Findings) -> Vec<FindingCode> {
    findings.iter().map(|f| f.code()).collect()
}
