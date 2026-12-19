//! Integer fixed-point helpers used by the estimators (no floating point,
//! no `libm`).
//!
//! # Base-2 logarithm algorithm
//!
//! [`log2_q16`] returns `log2(x)` in unsigned Q16.16:
//!
//! 1. The integer part is the index of the most significant set bit.
//! 2. `x` is normalised to a 32-bit mantissa `m` in `[2^31, 2^32)`, i.e. a
//!    Q1.31 value in `[1.0, 2.0)` (left shift if `x < 2^31`, right shift
//!    otherwise; the right shift truncates bits below the 32 most significant).
//! 3. For each of the 16 fractional bits, from most to least significant:
//!    `m = (m * m) >> 31` (squaring doubles the logarithm); if `m >= 2.0`
//!    the bit is 1 and `m` is halved.
//!
//! Properties relied on by tests:
//!
//! - Powers of two are exact (`m` stays exactly 1.0).
//! - The mantissa of `2x` equals the mantissa of `x`, so
//!   `log2_q16(2x) - log2_q16(x) == 1 << 16` exactly (for `2x` not overflowing).
//!
//! Error estimate (not a proof): each squaring truncates below 2^-31 and the
//! truncation error can at most double per step, so the computed fraction is
//! believed to be within `2^-14` of the true value; the result is otherwise
//! rounded toward zero.
//!
//! [`isqrt_u128`] is the classical digit-by-digit (base 4) integer square root
//! returning `floor(sqrt(n))`.

/// Number of fractional bits in the Q16.16 values used by this crate.
pub const FRAC_BITS: u32 = 16;

/// `1.0` in Q16.16.
pub const ONE_Q16: u32 = 1 << FRAC_BITS;

/// Base-2 logarithm of `x` in unsigned Q16.16. Returns `None` for `x == 0`.
///
/// The result is at most `63.99998...` (`< 64 << 16`), so it always fits `u32`.
#[must_use]
pub fn log2_q16(x: u64) -> Option<u32> {
    if x == 0 {
        return None;
    }
    // 0..=63 because x != 0.
    let int_part: u32 = 63 - x.leading_zeros();
    // Mantissa in Q1.31, in [2^31, 2^32).
    let mut m: u64 = if int_part >= 31 {
        x >> (int_part - 31)
    } else {
        x << (31 - int_part)
    };
    let mut frac: u32 = 0;
    let mut bit: u32 = 1 << (FRAC_BITS - 1);
    while bit != 0 {
        // m < 2^32, so m * m < 2^64: no overflow.
        m = (m * m) >> 31;
        if m >= (1u64 << 32) {
            m >>= 1;
            frac |= bit;
        }
        bit >>= 1;
    }
    Some((int_part << FRAC_BITS) | frac)
}

/// Floor of the square root of `n` (digit-by-digit method, no division).
#[must_use]
pub fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut rem = n;
    let mut result: u128 = 0;
    // Highest power of four that is <= n.
    let shift = (127 - n.leading_zeros()) & !1u32;
    let mut bit: u128 = 1u128 << shift;
    while bit != 0 {
        // With b0 the initial `bit` (<= 2^126), `result` stays below 2 * b0
        // and `bit <= b0`, so the sum stays below 3 * 2^126 < 2^128.
        let candidate = result + bit;
        if rem >= candidate {
            rem -= candidate;
            result = (result >> 1) + bit;
        } else {
            result >>= 1;
        }
        bit >>= 2;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{isqrt_u128, log2_q16, ONE_Q16};

    #[test]
    fn log2_of_zero_is_none() {
        assert_eq!(log2_q16(0), None);
    }

    #[test]
    fn log2_of_powers_of_two_is_exact() {
        for k in 0..64u32 {
            assert_eq!(log2_q16(1u64 << k), Some(k * ONE_Q16), "2^{k}");
        }
    }

    #[test]
    fn log2_doubling_adds_exactly_one() {
        for x in [1u64, 3, 5, 7, 10, 255, 1000, 12345, 1 << 40, (1 << 62) + 12345] {
            let a = log2_q16(x).unwrap();
            let b = log2_q16(x * 2).unwrap();
            assert_eq!(b - a, ONE_Q16, "x = {x}");
        }
    }

    #[test]
    fn log2_of_three_and_ten_within_tolerance() {
        // log2(3) * 65536 = 103872.10..., log2(10) * 65536 = 217705.87...
        let l3 = i64::from(log2_q16(3).unwrap());
        let l10 = i64::from(log2_q16(10).unwrap());
        // Tolerance 8 units (2^-13): twice the documented error estimate.
        assert!((l3 - 103_872).abs() <= 8, "log2(3) q16 = {l3}");
        assert!((l10 - 217_705).abs() <= 8, "log2(10) q16 = {l10}");
    }

    #[test]
    fn log2_of_max_fits_below_64() {
        let v = log2_q16(u64::MAX).unwrap();
        assert!(v < 64 * ONE_Q16);
        assert!(v >= 63 * ONE_Q16);
    }

    #[test]
    fn log2_is_monotone_on_small_range() {
        let mut prev = 0;
        for x in 1..5000u64 {
            let v = log2_q16(x).unwrap();
            assert!(v >= prev, "x = {x}");
            prev = v;
        }
    }

    #[test]
    fn isqrt_small_values() {
        let expected = [0u128, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 4];
        for (n, &e) in expected.iter().enumerate() {
            assert_eq!(isqrt_u128(n as u128), e, "n = {n}");
        }
    }

    #[test]
    fn isqrt_perfect_squares_and_neighbours() {
        for r in [5u128, 255, 65_535, 1 << 20, (1 << 32) - 1, 1 << 40, u128::from(u64::MAX)] {
            let sq = r * r;
            assert_eq!(isqrt_u128(sq), r);
            assert_eq!(isqrt_u128(sq - 1), r - 1);
            assert_eq!(isqrt_u128(sq + 1), r);
        }
    }

    #[test]
    fn isqrt_of_u128_max() {
        // floor(sqrt(2^128 - 1)) = 2^64 - 1.
        assert_eq!(isqrt_u128(u128::MAX), u128::from(u64::MAX));
    }
}
