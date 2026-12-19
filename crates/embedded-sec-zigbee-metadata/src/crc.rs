//! IEEE 802.15.4 frame check sequence (FCS).
//!
//! IEEE Std 802.15.4-2006 §7.2.1.9 specifies a 16-bit ITU-T CRC (generator
//! polynomial x^16 + x^12 + x^5 + 1) over the MHR and MAC payload. Processed
//! least-significant bit first with an all-zero initial value and no final XOR,
//! it corresponds to the catalogued algorithm CRC-16/KERMIT
//! (width 16, poly 0x1021, init 0x0000, refin/refout true, xorout 0x0000,
//! check value 0x2189 for ASCII `"123456789"`). The FCS is carried in the frame
//! low-order byte first, i.e. little-endian.
//!
//! This is an error-detection checksum, not a cryptographic primitive.

/// Reflected form of the polynomial 0x1021.
const POLY_REFLECTED: u16 = 0x8408;

/// Compute CRC-16/KERMIT over `data`.
///
/// Bounded: one pass, eight shift steps per input byte.
#[must_use]
pub fn crc16_kermit(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ POLY_REFLECTED
            } else {
                crc >> 1
            };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::crc16_kermit;

    #[test]
    fn catalogue_check_value() {
        // Public CRC catalogue check value for CRC-16/KERMIT.
        assert_eq!(crc16_kermit(b"123456789"), 0x2189);
    }

    #[test]
    fn empty_and_zero_inputs() {
        // init 0, xorout 0: nothing to shift in.
        assert_eq!(crc16_kermit(&[]), 0x0000);
        // A zero byte leaves a zero register unchanged.
        assert_eq!(crc16_kermit(&[0x00]), 0x0000);
    }

    #[test]
    fn single_byte_hand_derivation() {
        // crc = 0x0001 after XOR; 8 steps:
        // 1: lsb 1 -> 0x0000 ^ 0x8408 = 0x8408
        // 2: lsb 0 -> 0x4204   3: -> 0x2102   4: -> 0x1081
        // 5: lsb 1 -> 0x0840 ^ 0x8408 = 0x8C48
        // 6: -> 0x4624   7: -> 0x2312   8: -> 0x1189
        assert_eq!(crc16_kermit(&[0x01]), 0x1189);
    }

    #[test]
    fn appending_little_endian_crc_gives_zero_residue() {
        // Reflected CRC with zero xorout: CRC(data || crc_le) == 0.
        let data = b"123456789";
        let crc = crc16_kermit(data);
        let mut buf = [0u8; 11];
        buf[..9].copy_from_slice(data);
        buf[9..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(crc16_kermit(&buf), 0);
    }
}
