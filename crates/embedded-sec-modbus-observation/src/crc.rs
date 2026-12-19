//! CRC-16/MODBUS (an error-detection checksum, not a cryptographic primitive).
//!
//! Parameters (Modbus over Serial Line V1.02 §6.2.2; CRC catalogue entry `CRC-16/MODBUS`):
//! polynomial 0x8005 processed reflected (0xA001), initial value 0xFFFF, input and output
//! reflected, no final XOR. Check value for ASCII `"123456789"` is 0x4B37, residue 0x0000.
//! On the wire the CRC is appended **low byte first**.

/// Reflected CRC-16/MODBUS polynomial.
const POLY_REFLECTED: u16 = 0xA001;

/// Compute CRC-16/MODBUS over `data` (bitwise; no table, so no extra flash for one).
#[must_use]
pub fn crc16_modbus(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_check_value() {
        // CRC catalogue (reveng) CRC-16/MODBUS: check = 0x4B37 over ASCII "123456789".
        assert_eq!(crc16_modbus(b"123456789"), 0x4B37);
    }

    #[test]
    fn empty_input_returns_init() {
        // No bytes processed and no final XOR, so the result is the initial value.
        assert_eq!(crc16_modbus(&[]), 0xFFFF);
    }

    #[test]
    fn residue_is_zero_when_crc_appended_low_byte_first() {
        // Catalogue residue for CRC-16/MODBUS is 0x0000: a reflected CRC with xorout 0
        // computed over message || crc_le yields zero.
        let msg = b"123456789";
        let crc = crc16_modbus(msg);
        let mut buf = [0u8; 11];
        buf[..9].copy_from_slice(msg);
        buf[9..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(crc16_modbus(&buf), 0x0000);
    }
}
