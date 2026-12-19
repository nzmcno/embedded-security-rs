use core::fmt;

use crate::fixed::{FRAC_BITS, ONE_Q16};

/// An amount of information in bits, stored as unsigned Q16.16 fixed point
/// (`raw / 65536` bits). Resolution is `2^-16` bits (~0.0000153).
///
/// For per-byte estimates the range is `0..=8.0` ([`EntropyBits::MAX_PER_BYTE`]).
/// This is a *statistical estimate of the supplied sample*, not a
/// cryptographic guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EntropyBits(u32);

impl EntropyBits {
    /// Zero bits.
    pub const ZERO: Self = Self(0);
    /// Eight bits: the maximum Shannon or min-entropy of a byte.
    pub const MAX_PER_BYTE: Self = Self(8 * ONE_Q16);

    /// Builds a value from raw Q16.16.
    #[must_use]
    pub const fn from_q16(raw: u32) -> Self {
        Self(raw)
    }

    /// Builds a value from thousandths of a bit (e.g. `7_500` = 7.5 bits),
    /// rounding down to the Q16.16 grid. Saturates at `u32::MAX` raw.
    #[must_use]
    pub const fn from_milli_bits(milli: u32) -> Self {
        let raw = (milli as u64 * ONE_Q16 as u64) / 1000;
        if raw > u32::MAX as u64 {
            Self(u32::MAX)
        } else {
            Self(raw as u32)
        }
    }

    /// Raw Q16.16 value.
    #[must_use]
    pub const fn to_q16(self) -> u32 {
        self.0
    }

    /// Whole bits (fraction discarded).
    #[must_use]
    pub const fn whole_bits(self) -> u32 {
        self.0 >> FRAC_BITS
    }

    /// Value in thousandths of a bit, rounded down.
    #[must_use]
    pub const fn to_milli_bits(self) -> u32 {
        // u32::MAX * 1000 < 2^42, then >> 16 < 2^26: fits u32.
        ((self.0 as u64 * 1000) >> FRAC_BITS) as u32
    }

    /// Lossy conversion to `f32` (no `libm` needed; plain division).
    #[must_use]
    pub fn to_f32(self) -> f32 {
        // Values up to 2^32 are represented with f32 rounding; fine for display.
        self.0 as f32 / ONE_Q16 as f32
    }
}

impl fmt::Display for EntropyBits {
    /// Prints the value with four decimals, rounded down (e.g. `7.9921`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 >> FRAC_BITS;
        let frac = (u64::from(self.0 & (ONE_Q16 - 1)) * 10_000) >> FRAC_BITS;
        write!(f, "{whole}.{frac:04}")
    }
}

#[cfg(test)]
mod tests {
    use super::EntropyBits;
    use std::string::ToString;

    #[test]
    fn constants() {
        assert_eq!(EntropyBits::MAX_PER_BYTE.to_q16(), 8 << 16);
        assert_eq!(EntropyBits::MAX_PER_BYTE.whole_bits(), 8);
        assert_eq!(EntropyBits::ZERO.to_milli_bits(), 0);
    }

    #[test]
    fn milli_bits_round_trip_on_exact_values() {
        // 7.5 bits = 7.5 * 65536 = 491520 exactly.
        assert_eq!(EntropyBits::from_milli_bits(7_500).to_q16(), 491_520);
        assert_eq!(EntropyBits::from_milli_bits(7_500).to_milli_bits(), 7_500);
        assert_eq!(EntropyBits::from_milli_bits(8_000), EntropyBits::MAX_PER_BYTE);
    }

    #[test]
    fn milli_bits_saturates() {
        assert_eq!(EntropyBits::from_milli_bits(u32::MAX).to_q16(), u32::MAX);
    }

    #[test]
    fn display_four_decimals() {
        assert_eq!(EntropyBits::MAX_PER_BYTE.to_string(), "8.0000");
        assert_eq!(EntropyBits::from_q16(1 << 15).to_string(), "0.5000");
        assert_eq!(EntropyBits::ZERO.to_string(), "0.0000");
    }

    #[test]
    fn f32_conversion() {
        assert_eq!(EntropyBits::from_q16(3 << 15).to_f32(), 1.5);
    }
}
