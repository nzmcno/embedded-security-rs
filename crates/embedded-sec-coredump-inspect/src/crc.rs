//! CRC-32 with the semantics of the ESP ROM helper `esp_rom_crc32_le`.
//!
//! ESP-IDF up to v5.5 protects a core dump with `esp_rom_crc32_le(0, data, len)`. That helper
//! inverts the seed on entry and the result on exit around a reflected CRC-32 with polynomial
//! 0x04C11DB7 (reflected 0xEDB88320). With seed 0 this is CRC-32/ISO-HDLC: init and xorout
//! 0xFFFFFFFF, input and output reflected, check value 0xCBF43926.
//!
//! Bit-wise, without a table: small and constant in memory. CRC-32 detects accidental damage.
//! It is not a cryptographic primitive, and anyone can compute a matching value.

/// Reflected CRC-32 polynomial (IEEE 802.3).
const POLY_REFLECTED: u32 = 0xEDB8_8320;

/// CRC-32 with `esp_rom_crc32_le` semantics.
///
/// `crc32_le(0, data)` is CRC-32/ISO-HDLC, the same as zlib's `crc32`. Results chain:
/// `crc32_le(crc32_le(s, a), b)` equals `crc32_le(s, a ++ b)`.
#[must_use]
pub const fn crc32_le(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY_REFLECTED & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_hdlc_check_value() {
        // Published check value of CRC-32/ISO-HDLC.
        assert_eq!(crc32_le(0, b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input_returns_the_seed() {
        // !(!seed) == seed when no byte is processed.
        assert_eq!(crc32_le(0, &[]), 0);
        assert_eq!(crc32_le(0x1234_5678, &[]), 0x1234_5678);
    }

    #[test]
    fn single_ff_byte_hand_derived() {
        // Register !0 = FFFFFFFF, XOR FF -> FFFFFF00. The low eight bits are 0, so all eight
        // steps only shift: 00FFFFFF. Output !00FFFFFF = FF000000.
        assert_eq!(crc32_le(0, &[0xFF]), 0xFF00_0000);
    }

    #[test]
    fn four_ff_bytes_hand_derived() {
        // Continuing the test above: 00FFFFFF ^ FF = 00FFFF00 -> 0000FFFF -> 000000FF -> 0.
        // Output !0 = FFFFFFFF.
        assert_eq!(crc32_le(0, &[0xFF; 4]), 0xFFFF_FFFF);
    }

    #[test]
    fn single_byte_one_hand_derived() {
        // Seed FFFFFFFF gives register 0; XOR 01 -> 00000001. Eight steps:
        //  1: odd  -> 00000000 ^ EDB88320 = EDB88320
        //  2: even -> 76DC4190    3: 3B6E20C8    4: 1DB71064    5: 0EDB8832    6: 076DC419
        //  7: odd  -> 03B6E20C ^ EDB88320 = EE0E612C
        //  8: even -> 77073096
        // Output !77073096 = 88F8CF69.
        assert_eq!(crc32_le(0xFFFF_FFFF, &[0x01]), 0x88F8_CF69);
    }

    #[test]
    fn chaining_matches_a_single_pass() {
        let data = b"123456789";
        for split in 0..=data.len() {
            let (a, b) = data.split_at(split);
            assert_eq!(crc32_le(crc32_le(0, a), b), 0xCBF4_3926);
        }
    }
}
