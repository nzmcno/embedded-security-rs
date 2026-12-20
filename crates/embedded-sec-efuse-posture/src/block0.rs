//! BLOCK0 input container and bit-field extraction.

use crate::error::Error;
use crate::table::{Field, FieldDef};

/// Number of 32-bit words in ESP32-S3 eFuse BLOCK0 as exposed by the read registers.
pub const BLOCK0_WORDS: usize = 6;

/// Byte length of the byte form of [`Block0`] (`BLOCK0_WORDS * 4`).
pub const BLOCK0_BYTES: usize = BLOCK0_WORDS * 4;

/// The six BLOCK0 read-register words supplied by the caller.
///
/// # Word order
///
/// | Index | Register (ESP32-S3 TRM v1.8, §5.3.3 Table 5.3-4) | Offset | CSV bits |
/// |---|---|---|---|
/// | 0 | `EFUSE_RD_WR_DIS_REG` ("BLOCK0 data register 0") | 0x2C | 0..=31 |
/// | 1 | `EFUSE_RD_REPEAT_DATA0_REG` | 0x30 | 32..=63 |
/// | 2 | `EFUSE_RD_REPEAT_DATA1_REG` | 0x34 | 64..=95 |
/// | 3 | `EFUSE_RD_REPEAT_DATA2_REG` | 0x38 | 96..=127 |
/// | 4 | `EFUSE_RD_REPEAT_DATA3_REG` | 0x3C | 128..=159 |
/// | 5 | `EFUSE_RD_REPEAT_DATA4_REG` ("BLOCK0 data register 5") | 0x40 | 160..=191 |
///
/// This is the order ESP-IDF uses for BLOCK0 (`range_read_addr_blocks` in
/// `components/efuse/esp32s3/esp_efuse_utility.c`, v6.1.1). Bit 0 of a word
/// is its least significant bit.
///
/// # Byte form
///
/// [`Block0::from_le_bytes`] takes exactly [`BLOCK0_BYTES`] (24) bytes: the
/// six words in the order above, each little-endian. This is the memory image
/// of the six consecutive registers on the (little-endian) chip.
///
/// BLOCK0 contains configuration and protection bits only. It holds no key
/// material and no MAC address (those live in BLOCK1 and BLOCK4..BLOCK9), so
/// the derived `Debug` does not leak secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Block0 {
    words: [u32; BLOCK0_WORDS],
}

impl Block0 {
    /// All-zero BLOCK0 (a factory-fresh chip: no eFuse burned).
    pub const ZERO: Self = Self {
        words: [0; BLOCK0_WORDS],
    };

    /// Wraps the six register words (see the type documentation for the order).
    #[must_use]
    pub const fn from_words(words: [u32; BLOCK0_WORDS]) -> Self {
        Self { words }
    }

    /// Parses the 24-byte little-endian byte form.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes.len() == BLOCK0_BYTES`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != BLOCK0_BYTES {
            return Err(Error::InvalidLength {
                expected: BLOCK0_BYTES,
                actual: bytes.len(),
            });
        }
        let mut words = [0u32; BLOCK0_WORDS];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(4)) {
            if let Ok(quad) = <[u8; 4]>::try_from(chunk) {
                *word = u32::from_le_bytes(quad);
            }
        }
        Ok(Self { words })
    }

    /// The six words in register order.
    #[must_use]
    pub const fn words(&self) -> [u32; BLOCK0_WORDS] {
        self.words
    }

    /// One word by index (0..=5), or `None` when out of range.
    #[must_use]
    pub fn word(&self, index: usize) -> Option<u32> {
        self.words.get(index).copied()
    }

    /// The 24-byte little-endian byte form (inverse of [`Block0::from_le_bytes`]).
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; BLOCK0_BYTES] {
        let mut out = [0u8; BLOCK0_BYTES];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.words.iter()) {
            for (dst, src) in chunk.iter_mut().zip(word.to_le_bytes()) {
                *dst = src;
            }
        }
        out
    }

    /// Extracts the value of a table row (right-aligned, at most 32 bits).
    #[must_use]
    pub fn field(&self, def: &FieldDef) -> u32 {
        extract(&self.words, def.bit_start(), def.width)
    }

    /// Extracts an ESP32-S3 field by identifier.
    #[must_use]
    pub fn get(&self, field: Field) -> u32 {
        field.esp32s3_def().map_or(0, |def| self.field(def))
    }

    /// Single-bit fields as `bool` (`true` when the low bit of the value is set).
    #[must_use]
    pub fn flag(&self, field: Field) -> bool {
        self.get(field) & 1 == 1
    }

    /// Returns a copy with `field` set to `value`.
    ///
    /// Bits of `value` above the field width are ignored. Intended for building
    /// synthetic fixtures and "what-if" comparisons; it does not model eFuse
    /// one-way programming (bits can be cleared here).
    #[must_use]
    pub fn with_field(mut self, field: Field, value: u32) -> Self {
        if let Some(def) = field.esp32s3_def() {
            insert(&mut self.words, def.bit_start(), def.width, value);
        }
        self
    }
}

impl From<[u32; BLOCK0_WORDS]> for Block0 {
    fn from(words: [u32; BLOCK0_WORDS]) -> Self {
        Self::from_words(words)
    }
}

/// Reads `width` (clamped to 32) bits starting at absolute bit `start`.
///
/// Bits that fall outside the six words read as 0, so the function is total.
/// Ranges may straddle word boundaries.
fn extract(words: &[u32; BLOCK0_WORDS], start: u16, width: u8) -> u32 {
    let mut value = 0u32;
    for i in 0..width.min(32) {
        let abs = u32::from(start) + u32::from(i);
        let bit = words
            .get((abs / 32) as usize)
            .map_or(0, |word| (word >> (abs % 32)) & 1);
        value |= bit << i;
    }
    value
}

/// Writes the low `width` (clamped to 32) bits of `value` at absolute bit `start`.
/// Bits outside the six words are dropped.
fn insert(words: &mut [u32; BLOCK0_WORDS], start: u16, width: u8, value: u32) {
    for i in 0..width.min(32) {
        let abs = u32::from(start) + u32::from(i);
        if let Some(word) = words.get_mut((abs / 32) as usize) {
            let mask = 1u32 << (abs % 32);
            if (value >> i) & 1 == 1 {
                *word |= mask;
            } else {
                *word &= !mask;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::ESP32S3_BLOCK0_FIELDS;

    #[test]
    fn byte_length_boundaries() {
        for len in [0usize, 1, 4, 23, 25, 32, 48] {
            let buf = [0u8; 48];
            let input = &buf[..len];
            assert_eq!(
                Block0::from_le_bytes(input),
                Err(Error::InvalidLength {
                    expected: 24,
                    actual: len
                })
            );
        }
        assert_eq!(Block0::from_le_bytes(&[0u8; 24]), Ok(Block0::ZERO));
    }

    #[test]
    fn byte_order_is_word0_first_little_endian() {
        let mut bytes = [0u8; 24];
        // Word 0 = 0x04030201, word 5 = 0xA0B0C0D0.
        bytes[..4].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        bytes[20..].copy_from_slice(&[0xD0, 0xC0, 0xB0, 0xA0]);
        let b = Block0::from_le_bytes(&bytes).unwrap();
        assert_eq!(b.words(), [0x0403_0201, 0, 0, 0, 0, 0xA0B0_C0D0]);
        assert_eq!(b.to_le_bytes(), bytes);
        assert_eq!(b.word(0), Some(0x0403_0201));
        assert_eq!(b.word(6), None);
    }

    #[test]
    fn extract_bit_zero_and_bit_31() {
        let words = [0x8000_0001, 0, 0, 0, 0, 0];
        assert_eq!(extract(&words, 0, 1), 1);
        assert_eq!(extract(&words, 31, 1), 1);
        assert_eq!(extract(&words, 1, 30), 0);
        assert_eq!(extract(&words, 0, 32), 0x8000_0001);
    }

    #[test]
    fn extract_across_word_boundary() {
        // Bits 30, 31 of word 0 and bits 0, 1 of word 1 -> 4-bit value from bit 30.
        // word0 bit30 = 1, bit31 = 0; word1 bit0 = 1, bit1 = 1 -> 0b1101 = 13.
        let words = [0x4000_0000, 0x0000_0003, 0, 0, 0, 0];
        assert_eq!(extract(&words, 30, 4), 0b1101);
        // 32-bit window straddling words 1 and 2: bits 48..=79.
        let words = [0, 0xFFFF_0000, 0x0000_0001, 0, 0, 0];
        assert_eq!(extract(&words, 48, 32), 0x0001_FFFF);
    }

    #[test]
    fn extract_past_end_reads_zero_and_width_is_clamped() {
        let words = [u32::MAX; 6];
        assert_eq!(extract(&words, 191, 1), 1);
        assert_eq!(extract(&words, 190, 4), 0b0011);
        assert_eq!(extract(&words, 192, 32), 0);
        assert_eq!(extract(&words, u16::MAX, 32), 0);
        assert_eq!(extract(&words, 0, 255), u32::MAX);
        assert_eq!(extract(&words, 0, 0), 0);
    }

    #[test]
    fn insert_round_trips_and_masks() {
        let mut words = [0u32; 6];
        insert(&mut words, 30, 4, 0b1101);
        assert_eq!(words[0], 0x4000_0000);
        assert_eq!(words[1], 0x0000_0003);
        assert_eq!(extract(&words, 30, 4), 0b1101);
        // Upper bits of the value beyond the width are ignored.
        let mut words = [0u32; 6];
        insert(&mut words, 0, 3, 0xFFFF_FFF5);
        assert_eq!(words[0], 0b101);
        // Clearing works too.
        let mut words = [u32::MAX; 6];
        insert(&mut words, 4, 4, 0);
        assert_eq!(words[0], 0xFFFF_FF0F);
        // Out of range writes are dropped.
        let mut words = [0u32; 6];
        insert(&mut words, 190, 4, 0xF);
        assert_eq!(words[5], 0xC000_0000);
    }

    #[test]
    fn every_table_field_round_trips_through_with_field() {
        for def in ESP32S3_BLOCK0_FIELDS {
            let max = if def.width >= 32 {
                u32::MAX
            } else {
                (1u32 << def.width) - 1
            };
            for value in [0, 1, max, max >> 1] {
                let b = Block0::ZERO.with_field(def.field, value);
                assert_eq!(b.get(def.field), value, "{}", def.name);
                // No other table field is disturbed.
                for other in ESP32S3_BLOCK0_FIELDS {
                    if other.field != def.field {
                        assert_eq!(b.get(other.field), 0, "{} vs {}", def.name, other.name);
                    }
                }
            }
            // All-ones block: field reads as all ones.
            assert_eq!(Block0::from_words([u32::MAX; 6]).get(def.field), max);
        }
    }

    #[test]
    fn field_word_boundaries_from_table() {
        // KEY_PURPOSE_1 occupies word 2 bits 28..=31 (CSV 92..=95).
        let b = Block0::from_words([0, 0, 0xF000_0000, 0, 0, 0]);
        assert_eq!(b.get(Field::KeyPurpose1), 0xF);
        assert_eq!(b.get(Field::KeyPurpose0), 0);
        assert_eq!(b.get(Field::KeyPurpose2), 0);
        // DIS_USB_OTG_DOWNLOAD_MODE is word 4 bit 31 (CSV 159).
        let b = Block0::from_words([0, 0, 0, 0, 0x8000_0000, 0]);
        assert!(b.flag(Field::DisUsbOtgDownloadMode));
        assert_eq!(b.get(Field::SecureVersion), 0);
        // WR_DIS bit 31 (SOFT_DIS_JTAG write protection).
        let b = Block0::from_words([0x8000_0000, 0, 0, 0, 0, 0]);
        assert_eq!(b.get(Field::WrDis), 0x8000_0000);
        assert_eq!(b.get(Field::RdDis), 0);
        // RD_DIS is word 1 bits 0..=6; bit 7 is outside the field.
        let b = Block0::from_words([0, 0xFF, 0, 0, 0, 0]);
        assert_eq!(b.get(Field::RdDis), 0x7F);
        // SECURE_VERSION is word 4 bits 14..=29.
        let b = Block0::from_words([0, 0, 0, 0, 0x3FFF_C000, 0]);
        assert_eq!(b.get(Field::SecureVersion), 0xFFFF);
        assert!(!b.flag(Field::DisUsbOtgDownloadMode));
        assert!(!b.flag(Field::EnableSecurityDownload));
    }

    #[test]
    fn from_array() {
        let b: Block0 = [1, 2, 3, 4, 5, 6].into();
        assert_eq!(b.words(), [1, 2, 3, 4, 5, 6]);
    }
}
