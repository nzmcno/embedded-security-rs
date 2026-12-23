//! CRC-32 with the semantics of the ESP ROM helper `esp_rom_crc32_le`.
//!
//! `esp_rom_crc32_le(crc, buf, len)` (ESP-IDF `components/esp_rom/include/esp_rom_crc.h`)
//! inverts the seed on entry and the result on exit around a reflected CRC-32 update with
//! polynomial 0x04C11DB7 (reflected form 0xEDB88320).
//!
//! The OTA select entry CRC is `esp_rom_crc32_le(UINT32_MAX, &ota_seq, 4)`
//! (`bootloader_common_ota_select_crc`, `components/bootloader_support/src/
//! bootloader_common_loader.c`): the register starts at `!0xFFFFFFFF = 0`, the four
//! little-endian bytes of `ota_seq` are processed and the result is inverted. ESP-IDF's
//! host tool `otatool.py` computes the same value as
//! `binascii.crc32(struct.pack('I', seq), 0xFFFFFFFF)`. In catalogue terms: width 32,
//! poly 0x04C11DB7, init 0x00000000, refin = refout = true, xorout 0xFFFFFFFF.
//! **Only `ota_seq` is covered**: the label, the state and the CRC field itself are not.
//!
//! Bit-wise implementation (no table): small and constant-memory. CRC-32 is an integrity
//! check against accidental corruption, not a cryptographic primitive; anyone can compute a
//! matching CRC for a crafted entry.

/// Reflected CRC-32 polynomial (IEEE 802.3), as used by ISO-HDLC and the ESP ROM.
const POLY_REFLECTED: u32 = 0xEDB8_8320;

/// Seed ESP-IDF passes to `esp_rom_crc32_le` for the OTA select entry CRC (`UINT32_MAX`).
pub const OTA_SELECT_CRC_SEED: u32 = 0xFFFF_FFFF;

/// CRC-32 with `esp_rom_crc32_le` semantics: `!update(!seed, data)`.
///
/// `crc32_le(0, data)` is the common CRC-32/ISO-HDLC (zlib `crc32(data)`); results chain:
/// `crc32_le(crc32_le(s, a), b) == crc32_le(s, a ++ b)`.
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

/// The CRC ESP-IDF stores in an OTA select entry for a given `ota_seq`:
/// `crc32_le(0xFFFFFFFF, ota_seq.to_le_bytes())`.
#[must_use]
pub const fn ota_select_crc(sequence: u32) -> u32 {
    crc32_le(OTA_SELECT_CRC_SEED, &sequence.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_hdlc_check_value() {
        // Published check value of CRC-32/ISO-HDLC (zlib crc32(b"123456789")).
        assert_eq!(crc32_le(0, b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input_returns_seed() {
        // !(!seed) == seed when no byte is processed.
        assert_eq!(crc32_le(0, &[]), 0);
        assert_eq!(crc32_le(OTA_SELECT_CRC_SEED, &[]), 0xFFFF_FFFF);
        assert_eq!(crc32_le(0x1234_5678, &[]), 0x1234_5678);
    }

    #[test]
    fn sequence_zero_crc_is_all_ones() {
        // Hand derivation: register = !0xFFFFFFFF = 0. XOR with a zero byte keeps 0; each
        // shift step sees lsb 0 (mask 0), so the register stays 0 for all four bytes.
        // Output = !0 = 0xFFFFFFFF. Consequence: a sector whose first word was programmed
        // to zero and whose remaining bytes are still erased (0xFF) holds a *valid* entry.
        assert_eq!(ota_select_crc(0), 0xFFFF_FFFF);
    }

    #[test]
    fn single_byte_one_hand_derived() {
        // Register 0, XOR 0x01 -> 0x00000001. Eight reflected shift steps:
        //  1: lsb1 -> 0x00000000 ^ 0xEDB88320 = 0xEDB88320
        //  2: lsb0 -> 0x76DC4190    3: lsb0 -> 0x3B6E20C8    4: lsb0 -> 0x1DB71064
        //  5: lsb0 -> 0x0EDB8832    6: lsb0 -> 0x076DC419
        //  7: lsb1 -> 0x03B6E20C ^ 0xEDB88320 = 0xEE0E612C
        //  8: lsb0 -> 0x77073096   (the familiar table entry T[1])
        // Output = !0x77073096 = 0x88F8CF69.
        assert_eq!(crc32_le(OTA_SELECT_CRC_SEED, &[0x01]), 0x88F8_CF69);
    }

    #[test]
    fn ota_sequence_known_answers_hand_derived() {
        // Register 0, XOR first byte 0x01 -> 1, then 32 shift steps in total (the three
        // following bytes are zero, so they only shift). `v(k)` is the register after k
        // steps; an odd value shifts and XORs 0xEDB88320, an even value only shifts.
        //  v8  = 77073096 (test above)   v9  = 3B83984B   v10 = F0794F05   v11 = 958424A2
        //  v12 = 4AC21251   v13 = C8D98A08   v14 = 646CC504   v15 = 32366282
        //  v16 = 191B3141   v17 = E1351B80   v18 = 709A8DC0   v19 = 384D46E0
        //  v20 = 1C26A370   v21 = 0E1351B8   v22 = 0709A8DC   v23 = 0384D46E
        //  v24 = 01C26A37   v25 = ED59B63B   v26 = 9B14583D   v27 = A032AF3E
        //  v28 = 5019579F   v29 = C5B428EF   v30 = 8F629757   v31 = AA09C88B
        //  v32 = B8BC6765
        // Sequence 1 -> !v32.
        assert_eq!(ota_select_crc(1), 0x4743_989A);
        // Sequence 2: the first step only shifts 2 -> 1, leaving 31 steps -> !v31.
        assert_eq!(ota_select_crc(2), 0x55F6_3774);
        // Sequence 4: two plain shifts, 30 steps left -> !v30.
        assert_eq!(ota_select_crc(4), 0x709D_68A8);
        // The update with register 0 is linear over XOR: 3 = 1 ^ 2 -> !(v32 ^ v31)
        // = !(B8BC6765 ^ AA09C88B) = !12B5AFEE.
        assert_eq!(ota_select_crc(3), 0xED4A_5011);
    }

    #[test]
    fn erased_sequence_crc_is_not_erased() {
        // XOR of the first four data bytes into the register makes register 0 with data
        // FFFFFFFF equivalent to register FFFFFFFF with data 00000000 (seed 0).
        assert_eq!(ota_select_crc(u32::MAX), crc32_le(0, &[0, 0, 0, 0]));
        // The update is a bijection on the register, and only sequence 0 gives 0xFFFFFFFF,
        // so a fully erased entry never passes its CRC.
        assert_ne!(ota_select_crc(u32::MAX), u32::MAX);
    }

    #[test]
    fn chaining_matches_single_pass() {
        let data = 0x0102_0304u32.to_le_bytes();
        for split in 0..=data.len() {
            let (a, b) = data.split_at(split);
            assert_eq!(
                crc32_le(crc32_le(OTA_SELECT_CRC_SEED, a), b),
                crc32_le(OTA_SELECT_CRC_SEED, &data)
            );
        }
    }

    #[test]
    fn ota_variant_differs_from_iso_hdlc() {
        // Different register start values must give different results for a non-empty
        // input (CRC is affine in the initial register).
        let bytes = 1u32.to_le_bytes();
        assert_ne!(ota_select_crc(1), crc32_le(0, &bytes));
    }

    #[test]
    fn usable_in_const_context() {
        const C: u32 = ota_select_crc(0);
        assert_eq!(C, 0xFFFF_FFFF);
    }
}
