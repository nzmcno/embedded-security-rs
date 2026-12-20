//! CRC-32/ISO-HDLC, the integrity checksum of a Secure Boot v2 signature block.
//!
//! ESP-IDF accepts a block only if `block_crc == esp_rom_crc32_le(0, block, 1196)`
//! (`secure_boot_signatures_bootloader.c` L63–69 @ v6.1.1). Per `esp_rom_crc.h`
//! the ROM helper inverts the register before and after each call and uses the
//! reflected form of polynomial 0x04C11DB7, so a call with argument 0 equals
//! CRC-32/ISO-HDLC (init 0xFFFFFFFF, refin/refout, xorout 0xFFFFFFFF).
//!
//! This is a non-cryptographic integrity check, not a security primitive. It is
//! duplicated from `embedded-sec-secure-boot-block` on purpose so the package
//! stays self-contained (the `crc` crate 3.4 needs Rust 1.83).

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
            // All ones when the low bit is set, otherwise zero.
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
        // https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc
        assert_eq!(crc32_iso_hdlc(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input_is_zero() {
        // init 0xFFFFFFFF, no data, final inversion -> 0.
        assert_eq!(crc32_iso_hdlc(&[]), 0);
    }
}
