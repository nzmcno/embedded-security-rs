//! CRC-32/ISO-HDLC, the checksum in front of a U-Boot environment.
//!
//! Published parameters: polynomial 0x04C11DB7 (reflected 0xEDB88320), init and xorout
//! 0xFFFFFFFF, input and output reflected, check value 0xCBF43926. Bit-wise, without a table.
//! It detects damage only. Anyone who can write the block can compute a matching value.

/// Reflected polynomial.
const POLY_REFLECTED: u32 = 0xEDB8_8320;

/// Running CRC-32.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Crc32(u32);

impl Crc32 {
    pub(crate) const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.0 ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (self.0 & 1).wrapping_neg();
                self.0 = (self.0 >> 1) ^ (POLY_REFLECTED & mask);
            }
        }
    }

    pub(crate) const fn value(self) -> u32 {
        !self.0
    }
}

/// CRC-32 of `data`, the same as zlib's `crc32`.
///
/// Public so that callers can build test blocks. Not a cryptographic function.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(data);
    crc.value()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn no_data_gives_zero() {
        assert_eq!(crc32(&[]), 0);
    }

    #[test]
    fn four_ff_bytes_hand_derived() {
        // Register FFFFFFFF. Each FF clears the low byte, eight shifts follow without a
        // subtraction: 00FFFFFF, 0000FFFF, 000000FF, 00000000. Output !0.
        assert_eq!(crc32(&[0xFF; 4]), 0xFFFF_FFFF);
    }

    #[test]
    fn parts_give_the_same_result() {
        let data = b"123456789";
        for split in 0..=data.len() {
            let (a, b) = data.split_at(split);
            let mut crc = Crc32::new();
            crc.update(a);
            crc.update(b);
            assert_eq!(crc.value(), 0xCBF4_3926);
        }
    }
}
