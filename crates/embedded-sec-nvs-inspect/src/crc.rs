//! CRC-32 with the semantics of the ESP ROM helper `esp_rom_crc32_le`.
//!
//! `esp_rom_crc32_le(crc, buf, len)` (ESP-IDF `components/esp_rom/include/esp_rom_crc.h`)
//! inverts the seed on entry and the result on exit, using the reflected polynomial
//! 0xEDB88320. Consequences:
//!
//! - `crc32_le(0, data)` is plain CRC-32/ISO-HDLC (register init 0xFFFFFFFF, xorout
//!   0xFFFFFFFF); its published check value is `0xCBF43926` for `b"123456789"`.
//! - NVS calls the helper with seed `0xFFFFFFFF` (`nvs_types.cpp`, `nvs_page.cpp`), so the
//!   register starts at **0** and the output is inverted. The ESP-IDF host tool computes
//!   the same value as `zlib.crc32(data, 0xFFFFFFFF)`. [`nvs_crc32`] is that variant.
//! - Chaining holds: `crc32_le(crc32_le(s, a), b) == crc32_le(s, a ++ b)`.
//!
//! Bit-wise implementation (no table): small and constant-memory. CRC-32 is an integrity
//! check, not a cryptographic primitive.

/// Reflected CRC-32 polynomial (IEEE 802.3), as used by ISO-HDLC and the ESP ROM.
const POLY_REFLECTED: u32 = 0xEDB8_8320;

/// Seed NVS passes to `esp_rom_crc32_le` for every header, entry and data CRC.
pub const NVS_CRC_SEED: u32 = 0xFFFF_FFFF;

/// CRC-32 with `esp_rom_crc32_le` semantics: `!update(!seed, data)`.
#[must_use]
pub fn crc32_le(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY_REFLECTED & mask);
        }
    }
    !crc
}

/// The CRC-32 NVS stores in page headers, entries and variable-length data:
/// `crc32_le(NVS_CRC_SEED, data)`.
#[must_use]
pub fn nvs_crc32(data: &[u8]) -> u32 {
    crc32_le(NVS_CRC_SEED, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_hdlc_check_value() {
        // Published check value of CRC-32/ISO-HDLC (a.k.a. CRC-32, zlib crc32(data, 0)).
        assert_eq!(crc32_le(0, b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input_returns_seed() {
        // !(!seed) == seed when no byte is processed.
        assert_eq!(crc32_le(0, &[]), 0);
        assert_eq!(nvs_crc32(&[]), 0xFFFF_FFFF);
    }

    #[test]
    fn nvs_variant_of_zero_bytes() {
        // Hand derivation: the NVS register starts at !0xFFFFFFFF = 0. XOR with a zero
        // byte leaves 0; each of the 8 shift steps sees lsb 0, so mask = 0 and the
        // register stays 0. The output is !0 = 0xFFFFFFFF for any number of zeros.
        for n in 0..40 {
            assert_eq!(nvs_crc32(&std::vec![0u8; n]), 0xFFFF_FFFF);
        }
    }

    #[test]
    fn nvs_variant_differs_from_iso_hdlc() {
        assert_ne!(nvs_crc32(b"123456789"), crc32_le(0, b"123456789"));
    }

    #[test]
    fn chaining_matches_single_pass() {
        let data = b"synthetic nvs entry bytes 0123456789";
        for split in 0..=data.len() {
            let (a, b) = data.split_at(split);
            assert_eq!(crc32_le(crc32_le(NVS_CRC_SEED, a), b), nvs_crc32(data));
            assert_eq!(crc32_le(crc32_le(0, a), b), crc32_le(0, data));
        }
    }
}
