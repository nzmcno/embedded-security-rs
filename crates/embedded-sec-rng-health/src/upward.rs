//! Positive numbers with a 64-bit mantissa whose operations round up.
//!
//! `core` has no logarithm or power functions, and binomial probabilities span
//! thousands of binary orders of magnitude. Every operation here returns a value
//! that is at least the exact result, so a sum of products is an upper bound.
//! Each rounding adds less than one unit in the last place, a relative error
//! below `2^-63`.

/// The positive number `mantissa * 2^exponent`, with `mantissa >= 2^63`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Upward {
    mantissa: u64,
    exponent: i32,
}

impl Upward {
    /// The number 1.
    pub(crate) const ONE: Self = Self {
        mantissa: 1 << 63,
        exponent: -63,
    };

    /// `value * 2^exponent`, rounded up. `value` must not be zero.
    pub(crate) const fn new(value: u128, exponent: i32) -> Self {
        let bits = u128::BITS - value.leading_zeros();
        if bits <= 64 {
            let shift = 64 - bits;
            return Self {
                mantissa: (value << shift) as u64,
                exponent: exponent - shift as i32,
            };
        }
        let shift = bits - 64;
        let mut kept = value >> shift;
        if (kept << shift) != value {
            kept += 1;
        }
        let exponent = exponent + shift as i32;
        if kept >> 64 != 0 {
            // Rounding carried to 2^64.
            return Self {
                mantissa: 1 << 63,
                exponent: exponent + 1,
            };
        }
        Self {
            mantissa: kept as u64,
            exponent,
        }
    }

    /// `self * other`.
    pub(crate) const fn mul(self, other: Self) -> Self {
        Self::new(
            self.mantissa as u128 * other.mantissa as u128,
            self.exponent + other.exponent,
        )
    }

    /// `self * factor`. `factor` must not be zero.
    pub(crate) const fn mul_int(self, factor: u32) -> Self {
        Self::new(self.mantissa as u128 * factor as u128, self.exponent)
    }

    /// `self / divisor`. `divisor` must not be zero.
    pub(crate) const fn div_int(self, divisor: u32) -> Self {
        Self::new(
            ((self.mantissa as u128) << 64).div_ceil(divisor as u128),
            self.exponent - 64,
        )
    }

    /// `self / other`, an upper bound for the quotient of the two stored values.
    pub(crate) const fn div(self, other: Self) -> Self {
        Self::new(
            ((self.mantissa as u128) << 64).div_ceil(other.mantissa as u128),
            self.exponent - 64 - other.exponent,
        )
    }

    /// `self * 2^-shift`, exact.
    pub(crate) const fn halved(self, shift: u32) -> Self {
        Self {
            mantissa: self.mantissa,
            exponent: self.exponent - shift as i32,
        }
    }

    /// `self + other`.
    pub(crate) const fn add(self, other: Self) -> Self {
        let (high, low) = if self.exponent >= other.exponent {
            (self, other)
        } else {
            (other, self)
        };
        let gap = high.exponent - low.exponent;
        if gap > 63 {
            // `low` is below one unit in the last place of `high`.
            return Self::new(high.mantissa as u128 + 1, high.exponent);
        }
        // Below 2^127 + 2^64, so this cannot overflow.
        Self::new(
            ((high.mantissa as u128) << gap) + low.mantissa as u128,
            low.exponent,
        )
    }

    /// Whether `self > 2^-exponent`.
    pub(crate) const fn exceeds_power(self, exponent: u32) -> bool {
        // `self` lies in `[2^leading, 2^(leading + 1))`.
        let leading = self.exponent + 63;
        let limit = -(exponent as i32);
        leading > limit || (leading == limit && self.mantissa > 1 << 63)
    }

    /// `1 - self`, rounded up. `self` must be below 1 and at least `2^-64`.
    pub(crate) const fn one_minus(self) -> Self {
        // Below 1 means `exponent <= -64`; dropping bits here rounds the result up.
        let shift = (-64 - self.exponent) as u32;
        Self::new((1u128 << 64) - (self.mantissa >> shift) as u128, -64)
    }
}

/// `ceil(sqrt(value))`.
pub(crate) const fn sqrt_ceil(value: u128) -> u128 {
    // Find floor(sqrt(value)) from the highest bit down.
    let mut root: u128 = 0;
    let mut bit: u128 = 1 << 63;
    while bit != 0 {
        let candidate = root | bit;
        // `candidate < 2^64`, so the square fits.
        if candidate * candidate <= value {
            root = candidate;
        }
        bit >>= 1;
    }
    if root * root == value {
        root
    } else {
        root + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: u64 = 1 << 63;

    #[test]
    fn small_values_are_exact() {
        // 1 = 2^63 * 2^-63, 3 = (3 * 2^62) * 2^-62.
        assert_eq!(Upward::new(1, 0), Upward::ONE);
        assert_eq!(
            Upward::new(3, 0),
            Upward { mantissa: 3 << 62, exponent: -62 }
        );
    }

    #[test]
    fn wide_values_round_up() {
        // 2^64 is exact; 2^64 + 1 needs 65 bits and rounds up to 2 * (2^63 + 1).
        assert_eq!(
            Upward::new(1 << 64, 0),
            Upward { mantissa: TOP, exponent: 1 }
        );
        assert_eq!(
            Upward::new((1 << 64) + 1, 0),
            Upward { mantissa: TOP + 1, exponent: 1 }
        );
        // All ones rounds up to 2^128.
        assert_eq!(
            Upward::new(u128::MAX, 0),
            Upward { mantissa: TOP, exponent: 65 }
        );
    }

    #[test]
    fn exact_products_and_quotients() {
        let three = Upward::new(3, 0);
        assert_eq!(three.mul(three), Upward::new(9, 0));
        assert_eq!(three.mul_int(5), Upward::new(15, 0));
        assert_eq!(Upward::new(12, 0).div_int(4), three);
        assert_eq!(Upward::new(12, 0).div(three), Upward::new(4, 0));
        assert_eq!(three.halved(1), Upward::new(3, -1));
    }

    #[test]
    fn inexact_quotient_rounds_up() {
        // 1/3 = 0.0101..b. Its first 64 significant bits are 0xAAAA_AAAA_AAAA_AAAA,
        // followed by more ones, so rounding up gives ...AAAB.
        let third = Upward { mantissa: 0xAAAA_AAAA_AAAA_AAAB, exponent: -65 };
        assert_eq!(Upward::ONE.div_int(3), third);
        assert_eq!(Upward::ONE.div(Upward::new(3, 0)), third);
    }

    #[test]
    fn sums() {
        let one = Upward::ONE;
        assert_eq!(one.add(one), Upward::new(2, 0));
        assert_eq!(one.add(Upward::new(2, 0)), Upward::new(3, 0));
        assert_eq!(Upward::new(2, 0).add(one), Upward::new(3, 0));
        // 2^-63 is the last place of 1; anything smaller still rounds up to it.
        let next = Upward { mantissa: TOP + 1, exponent: -63 };
        assert_eq!(one.add(one.halved(63)), next);
        assert_eq!(one.add(one.halved(64)), next);
        assert_eq!(one.add(one.halved(30_000)), next);
    }

    #[test]
    fn comparison_with_powers_of_two() {
        let one = Upward::ONE;
        assert!(!one.exceeds_power(0));
        assert!(one.exceeds_power(1));
        let limit = one.halved(20);
        assert!(!limit.exceeds_power(20));
        assert!(limit.add(one.halved(83)).exceeds_power(20));
        assert!(limit.exceeds_power(21));
        assert!(!limit.exceeds_power(19));
    }

    #[test]
    fn complements() {
        let one = Upward::ONE;
        // 1 - 1/2 and 1 - 1/4 are exact.
        assert_eq!(one.halved(1).one_minus(), one.halved(1));
        assert_eq!(one.halved(2).one_minus(), Upward::new(3, -2));
        // 1 - 2^-32 = (2^32 - 1) * 2^-32.
        assert_eq!(
            one.halved(32).one_minus(),
            Upward::new((1 << 32) - 1, -32)
        );
    }

    #[test]
    fn square_roots() {
        // floor(sqrt(n)) is 0, 1, 1, 1, 2, 2, ..; the ceiling differs unless n is a square.
        for (value, root) in [(0, 0), (1, 1), (2, 2), (3, 2), (4, 2), (5, 3), (9, 3), (10, 4)] {
            assert_eq!(sqrt_ceil(value), root, "{value}");
        }
        assert_eq!(sqrt_ceil(1 << 126), 1 << 63);
        assert_eq!(sqrt_ceil((1 << 126) + 1), (1 << 63) + 1);
        // (2^64 - 1)^2 < 2^128 - 1 < (2^64)^2.
        assert_eq!(sqrt_ceil(u128::MAX), 1 << 64);
    }
}
