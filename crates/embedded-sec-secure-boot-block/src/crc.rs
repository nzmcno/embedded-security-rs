//! CRC-32/ISO-HDLC, the checksum used for the Secure Boot v2 signature block.
//!
//! ESP-IDF validates a block with `esp_rom_crc32_le(0, block, 1196)`. Per
//! `esp_rom_crc.h` the ROM helper inverts the register before and after each
//! call and uses the reflected polynomial 0x04C11DB7, so a call with argument
//! 0 equals CRC-32/ISO-HDLC (init 0xFFFFFFFF, refin/refout, xorout
//! 0xFFFFFFFF) — the common "zlib" CRC-32. This is an integrity check against
//! accidental corruption, not a cryptographic primitive.

/// Reflected form of the CRC-32 polynomial 0x04C11DB7.
const POLY_REFLECTED: u32 = 0xEDB8_8320;

/// Computes CRC-32/ISO-HDLC over `data` (bitwise, table-free).
///
/// Check value (CRC RevEng catalogue): `crc32_iso_hdlc(b"123456789") == 0xCBF4_3926`.
#[must_use]
pub fn crc32_iso_hdlc(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            // mask is all ones when the low bit is set, else zero.
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY_REFLECTED & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveng_check_value() {
        // CRC-32/ISO-HDLC "check" = 0xcbf43926,
        // https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc
        assert_eq!(crc32_iso_hdlc(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input() {
        // init 0xFFFFFFFF, no data, xorout 0xFFFFFFFF -> 0.
        assert_eq!(crc32_iso_hdlc(&[]), 0);
    }

    #[test]
    fn single_bit_change_is_detected() {
        let mut data = [0u8; 64];
        let base = crc32_iso_hdlc(&data);
        for i in 0..data.len() {
            for bit in 0..8 {
                data[i] ^= 1 << bit;
                assert_ne!(crc32_iso_hdlc(&data), base);
                data[i] ^= 1 << bit;
            }
        }
    }
}
