//! Field extraction boundaries through the public API.

mod common;

use common::posture;
use embedded_sec_efuse_posture::{Block0, Field, FlashEncryption, ESP32S3_BLOCK0_FIELDS};

/// Sets exactly one absolute BLOCK0 bit (0..192) and checks every table
/// field: the field that covers the bit reads `1 << (bit - bit_start)`, all
/// other fields read 0. Covers bit 0, bit 31 and every word boundary.
#[test]
fn single_bit_sweep_over_all_192_bits() {
    for abs in 0u32..192 {
        let mut words = [0u32; 6];
        words[(abs / 32) as usize] = 1 << (abs % 32);
        let block = Block0::from_words(words);
        let mut covering = 0;
        for def in ESP32S3_BLOCK0_FIELDS {
            let start = u32::from(def.bit_start());
            let end = start + u32::from(def.width);
            let value = block.field(def);
            if (start..end).contains(&abs) {
                covering += 1;
                assert_eq!(value, 1 << (abs - start), "{} bit {abs}", def.name);
            } else {
                assert_eq!(value, 0, "{} picked up bit {abs}", def.name);
            }
        }
        assert!(covering <= 1, "bit {abs} covered by {covering} fields");
    }
}

#[test]
fn word_and_bit31_boundaries() {
    // WR_DIS bit 31 (word 0 MSB).
    let b = Block0::from_words([0x8000_0000, 0, 0, 0, 0, 0]);
    assert_eq!(b.get(Field::WrDis), 0x8000_0000);
    // Word 1 MSB (CSV 63) belongs to no decoded field.
    let b = Block0::from_words([0, 0x8000_0000, 0, 0, 0, 0]);
    assert!(ESP32S3_BLOCK0_FIELDS.iter().all(|d| b.field(d) == 0));
    // KEY_PURPOSE_1 is the top nibble of word 2 (CSV 92..95).
    let b = Block0::from_words([0, 0, 0xB000_0000, 0, 0, 0]);
    assert_eq!(b.get(Field::KeyPurpose1), 0xB);
    // KEY_PURPOSE_2 is the bottom nibble of word 3 (CSV 96..99).
    let b = Block0::from_words([0, 0, 0, 0x0000_000A, 0, 0]);
    assert_eq!(b.get(Field::KeyPurpose2), 0xA);
    assert_eq!(b.get(Field::KeyPurpose1), 0);
    // DIS_USB_OTG_DOWNLOAD_MODE is word 4 MSB (CSV 159).
    let b = Block0::from_words([0, 0, 0, 0, 0x8000_0000, 0]);
    assert_eq!(b.get(Field::DisUsbOtgDownloadMode), 1);
    // Word 5 carries no decoded field.
    let b = Block0::from_words([0, 0, 0, 0, 0, u32::MAX]);
    assert!(ESP32S3_BLOCK0_FIELDS.iter().all(|d| b.field(d) == 0));
}

/// SPI_BOOT_CRYPT_CNT values 0, 1, 3, 7 written directly into word 2 bits 18..20.
#[test]
fn spi_boot_crypt_cnt_parity_cases() {
    // (value, bits set, enabled)
    let cases = [(0u32, 0u32, false), (1, 1, true), (3, 2, false), (7, 3, true)];
    for (value, bits, enabled) in cases {
        let p = posture([0, 0, value << 18, 0, 0, 0]);
        assert_eq!(u32::from(p.spi_boot_crypt_cnt()), value);
        assert_eq!(value.count_ones(), bits);
        assert_eq!(p.flash_encryption_enabled(), enabled, "value {value}");
        let mode = p.flash_encryption();
        assert_eq!(mode != FlashEncryption::Disabled, enabled, "value {value}");
    }
    // Neighbouring bits 17 and 21 do not leak into the counter.
    let p = posture([0, 0, (1 << 17) | (1 << 21), 0, 0, 0]);
    assert_eq!(p.spi_boot_crypt_cnt(), 0);
    assert!(!p.flash_encryption_enabled());
}

#[test]
fn soft_dis_jtag_bit_count() {
    // SOFT_DIS_JTAG = word 1 bits 16..18 (CSV 48..50).
    for raw in 0u32..8 {
        let p = posture([0, raw << 16, 0, 0, 0, 0]);
        assert_eq!(u32::from(p.soft_dis_jtag()), raw);
        assert_eq!(u32::from(p.soft_dis_jtag_bits()), raw.count_ones());
        assert_eq!(p.jtag_soft_disabled(), raw.count_ones() % 2 == 1);
    }
}

#[test]
fn key_purpose_unknown_values_decode() {
    use embedded_sec_efuse_posture::KeyPurpose;
    for raw in 12u32..16 {
        // KEY_PURPOSE_4 = word 3 bits 8..11.
        let p = posture([0, 0, 0, raw << 8, 0, 0]);
        let key = p.key(4).expect("index 4 exists");
        assert_eq!(key.purpose(), KeyPurpose::Unknown(raw as u8));
        assert_eq!(key.purpose().raw(), raw as u8);
    }
}
