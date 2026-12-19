//! Fixed-point constants and the integer square root.

/// Fractional bits of the Q16.16 values returned by this crate.
pub const FRAC_BITS: u32 = 16;

/// `1.0` in Q16.16.
pub const ONE_Q16: i64 = 1 << FRAC_BITS;

/// Floor of the square root of `n`, digit-by-digit (base 4) method.
///
/// Provided because `u128::isqrt` is only stable since Rust 1.84 and this
/// crate's MSRV is 1.81.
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
    use super::isqrt_u128;

    #[test]
    fn small_values() {
        let expected = [0u128, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 4];
        for (n, &e) in expected.iter().enumerate() {
            assert_eq!(isqrt_u128(n as u128), e, "n = {n}");
        }
    }

    #[test]
    fn squares_and_neighbours() {
        for r in [7u128, 1000, 65_536, (1 << 40) + 3, u128::from(u64::MAX)] {
            assert_eq!(isqrt_u128(r * r), r);
            assert_eq!(isqrt_u128(r * r - 1), r - 1);
            assert_eq!(isqrt_u128(r * r + 1), r);
        }
        assert_eq!(isqrt_u128(u128::MAX), u128::from(u64::MAX));
    }
}
