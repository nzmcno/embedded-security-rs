//! Cutoff values of the two tests, computed with integers.
//!
//! `H = millibits / 1000` bits per sample and `alpha = 2^-alpha_exponent`.

use crate::upward::{sqrt_ceil, Upward};

/// Binary digits kept of the fractional part of `H`.
const FRACTION_DIGITS: u32 = 48;

/// Cutoff of the repetition count test, SP 800-90B section 4.4.1:
/// `C = 1 + ceil(-log2(alpha) / H)`. Exact. `millibits` must not be zero.
pub(crate) const fn repetition(millibits: u32, alpha_exponent: u32) -> u32 {
    1 + (alpha_exponent * 1000).div_ceil(millibits)
}

/// Cutoff of the adaptive proportion test, SP 800-90B section 4.4.2, footnote 10:
/// the smallest `C >= 2` with `P(X >= C) <= alpha` for `X ~ Binomial(window, 2^-H)`.
///
/// `None` if a window of identical samples is more likely than `alpha`, so that
/// no cutoff within the window meets the bound.
///
/// Neither `window` nor `millibits` may be zero.
pub(crate) const fn proportion(
    window: u32,
    millibits: u32,
    alpha_exponent: u32,
) -> Option<u32> {
    smallest_count(window, millibits, alpha_exponent, 2)
}

/// Cutoff of the adaptive proportion test that counts the first sample of a window,
/// which always matches itself: the smallest `C >= 2` with `P(1 + X >= C) <= alpha`
/// for `X ~ Binomial(window - 1, 2^-H)`.
///
/// Equal to [`proportion`] or one higher. `None` if no cutoff within the window
/// meets the bound. `window` must be at least 2, `millibits` must not be zero.
pub(crate) const fn strict_proportion(
    window: u32,
    millibits: u32,
    alpha_exponent: u32,
) -> Option<u32> {
    match smallest_count(window - 1, millibits, alpha_exponent, 1) {
        Some(others) => Some(others + 1),
        None => None,
    }
}

/// The smallest `k >= lowest` with `P(X >= k) <= alpha` for
/// `X ~ Binomial(trials, 2^-H)`, or `None` if even `P(X = trials)` exceeds `alpha`.
///
/// `lowest`, `trials` and `millibits` must not be zero.
const fn smallest_count(
    trials: u32,
    millibits: u32,
    alpha_exponent: u32,
    lowest: u32,
) -> Option<u32> {
    // From here on `p` is the parameter of the distribution. It is not below
    // 2^-H, and P(X >= C) grows with p, so the result is not below the exact one.
    let p = max_probability(millibits);
    let odds = p.one_minus().div(p);

    // P(X = trials) = p^trials, by repeated squaring. Multiplying by one is exact.
    let mut term = Upward::ONE;
    let mut square = p;
    let mut remaining = trials;
    while remaining > 0 {
        if remaining % 2 == 1 {
            term = term.mul(square);
        }
        remaining /= 2;
        if remaining > 0 {
            square = square.mul(square);
        }
    }
    let mut tail = term;
    if tail.exceeds_power(alpha_exponent) {
        return None;
    }

    // Invariant: `term >= P(X = count)`, `tail >= P(X >= count)`, `tail <= alpha`.
    let mut count = trials;
    while count > lowest {
        // P(X = k-1) = P(X = k) * k / (trials - k + 1) * (1 - p) / p
        term = term
            .mul(odds)
            .mul_int(count)
            .div_int(trials - count + 1);
        tail = tail.add(term);
        if tail.exceeds_power(alpha_exponent) {
            break;
        }
        count -= 1;
    }
    Some(count)
}

/// `2^-H`, the probability of the most likely sample, rounded up.
const fn max_probability(millibits: u32) -> Upward {
    // 2^-(whole + 0.d1 d2 d3 ..) = 2^-whole * product of 2^-(2^-i) over the set
    // digits d_i. Digits after FRACTION_DIGITS are dropped, which raises the result.
    let mut remainder = millibits % 1000;
    let mut product = Upward::ONE;
    // 2^-(2^-i) * 2^64, starting at i = 0 with 1/2.
    let mut factor: u128 = 1 << 63;
    let mut digit = 0;
    while digit < FRACTION_DIGITS {
        // sqrt(f / 2^64) * 2^64 = sqrt(f * 2^64). `factor` stays below 2^64: the
        // last one is about 2^64 * (1 - ln(2) * 2^-48), some 45000 units below.
        factor = sqrt_ceil(factor << 64);
        remainder *= 2;
        if remainder >= 1000 {
            remainder -= 1000;
            product = product.mul(Upward::new(factor, -64));
        }
        digit += 1;
    }
    product.halved(millibits / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repetition_examples_from_the_publication() {
        // Section 4.4.1: H = 2, alpha = 2^-20 gives 1 + 20/2 = 11.
        assert_eq!(repetition(2000, 20), 11);
        // Section 4.4.1: H = 8 and about one false alarm in 10^12 = 2^39.9
        // samples gives six; 1 + 40/8 = 6.
        assert_eq!(repetition(8000, 40), 6);
    }

    #[test]
    fn repetition_rounds_up() {
        assert_eq!(repetition(1000, 30), 31);
        // 20/3 = 6.67, 21/3 = 7, 22/3 = 7.33
        assert_eq!(repetition(3000, 20), 8);
        assert_eq!(repetition(3000, 21), 8);
        assert_eq!(repetition(3000, 22), 9);
        // 20/0.3 = 66.67
        assert_eq!(repetition(300, 20), 68);
        // 20/32 = 0.625: the smallest cutoff is 2.
        assert_eq!(repetition(32_000, 20), 2);
        // 40/0.001
        assert_eq!(repetition(1, 40), 40_001);
    }

    #[test]
    fn whole_bits_give_exact_probabilities() {
        assert_eq!(max_probability(1000), Upward::ONE.halved(1));
        assert_eq!(max_probability(32_000), Upward::ONE.halved(32));
    }

    #[test]
    fn half_a_bit_gives_the_square_root() {
        // 2^-0.5 * 2^64 = sqrt(2^127); only the first digit of 0.5 is set.
        let root = sqrt_ceil(1 << 127);
        assert!(root * root >= 1 << 127);
        assert!((root - 1) * (root - 1) < 1 << 127);
        assert_eq!(max_probability(500), Upward::new(root, -64));
        assert_eq!(max_probability(2500), Upward::new(root, -66));
    }

    #[test]
    fn published_table() {
        // SP 800-90B, Table 2, alpha = 2^-20.
        let binary = [(200, 941), (400, 840), (600, 748), (800, 664), (1000, 589)];
        for (millibits, cutoff) in binary {
            assert_eq!(proportion(1024, millibits, 20), Some(cutoff), "{millibits}");
        }
        let other = [(500, 410), (1000, 311), (2000, 177), (4000, 62), (8000, 13)];
        for (millibits, cutoff) in other {
            assert_eq!(proportion(512, millibits, 20), Some(cutoff), "{millibits}");
        }
    }

    #[test]
    fn eight_bits_by_hand() {
        // X ~ Binomial(512, 1/256).
        // P(12) = C(512, 12) (1/256)^12 (255/256)^500
        //       = 2^12/12! * prod(1 - i/512, i < 12) * (255/256)^500
        //       = 8.551e-6 * 0.8782 * 0.14129 = 1.061e-6
        // P(k+1) = P(k) * (512 - k) / (k + 1) / 255:
        // P(13) = 1.600e-7   P(14) = 2.237e-8   P(15) = 2.913e-9  P(16) = 3.548e-10
        // P(17) = 4.06e-11   P(18) = 4.38e-12   P(19) = 4.46e-13
        // From k = 13 on each term is below 0.14 times the one before, so
        // P(X >= k) < P(k) / (1 - 0.14) < 1.17 P(k).
        //
        // 2^-20 = 9.537e-7:  P(12) above, 1.17 P(13) below.
        assert_eq!(proportion(512, 8000, 20), Some(13));
        // 2^-30 = 9.313e-10: P(15) above, 1.17 P(16) below.
        assert_eq!(proportion(512, 8000, 30), Some(16));
        // 2^-40 = 9.095e-13: P(18) above, 1.17 P(19) below.
        assert_eq!(proportion(512, 8000, 40), Some(19));
    }

    #[test]
    fn sixteen_bits_by_hand() {
        // With S(k) = C(512, k) * 2^(-16 k), Bonferroni's inequalities give
        // S(k) - k S(k+1) <= P(X >= k) <= S(k).
        // C(512, 2) = 130816      S(2) = 2^-15.0
        // C(512, 3) = 22238720    S(3) = 2^-23.6
        // C(512, 4) = 2829877120  S(4) = 2^-32.6
        // C(512, 5) = 2.875e11    S(5) = 2^-41.9
        assert_eq!(proportion(512, 16_000, 20), Some(3));
        assert_eq!(proportion(512, 16_000, 30), Some(4));
        assert_eq!(proportion(512, 16_000, 40), Some(5));
    }

    #[test]
    fn cutoff_is_never_below_two() {
        // P(X >= 1) <= 512 * 2^-32 = 2^-23, so the formula alone would give 1.
        assert_eq!(proportion(512, 32_000, 20), Some(2));
        // P(X >= 2) <= 130816 * 2^-64 = 2^-47
        assert_eq!(proportion(512, 32_000, 40), Some(2));
        // From about H = 28.5 the cutoff is 2 even for alpha = 2^-40:
        // 130816 = 2^16.9972, so S(2) = 2^-40.003 for H = 28.5 and 2^-39.9988 for
        // H = 28.498, where S(3) = 2^-61 is too small to matter.
        assert_eq!(proportion(512, 28_500, 40), Some(2));
        assert_eq!(proportion(512, 28_498, 40), Some(3));
    }

    #[test]
    fn strict_cutoffs_by_hand() {
        // The first sample is certain, so C - 1 matches among 511 samples are needed.
        // H = 8: P(X >= 12) = 1.22e-6 is above 2^-20 = 9.54e-7 (docs/design.md), and
        // P(X >= 13) is below 1.17 * 1.6e-7 (see `eight_bits_by_hand`).
        assert_eq!(strict_proportion(512, 8000, 20), Some(14));
        // H = 16: P(X >= 2) = 2^-15.0, P(X >= 3) < C(512, 3) * 2^-48 = 2^-23.6.
        assert_eq!(strict_proportion(512, 16_000, 20), Some(4));
        // H = 32: P(X >= 1) = 511 * 2^-32 = 2^-23.0, P(X >= 2) < 2^-47.
        assert_eq!(strict_proportion(512, 32_000, 20), Some(2));
        assert_eq!(strict_proportion(512, 32_000, 40), Some(3));
    }

    #[test]
    fn strict_cutoffs_for_one_bit_by_hand() {
        // With X ~ Binomial(W, 1/2) and Y ~ Binomial(W - 1, 1/2):
        // P(Y = k) = P(X = k) * 2 (W - k) / W, P(Y >= k) = P(X >= k) - P(Y = k - 1) / 2.
        // alpha = 2^-20 = 9.537e-7.
        //
        // W = 512: P(X = 310) = 3.739e-7, P(X >= 311) = 6.66e-7, so P(Y >= 310) = 8.14e-7
        // and P(Y >= 309) = 1.27e-6. The cutoff stays at 311.
        assert_eq!(proportion(512, 1000, 20), Some(311));
        assert_eq!(strict_proportion(512, 1000, 20), Some(311));
        // W = 1024: P(X = 588) = 3.048e-7, P(X >= 589) = 8.346e-7, so P(Y >= 588) = 9.644e-7
        // and P(Y >= 589) = 7.05e-7. The cutoff rises from 589 to 590.
        assert_eq!(proportion(1024, 1000, 20), Some(589));
        assert_eq!(strict_proportion(1024, 1000, 20), Some(590));
    }

    #[test]
    fn strict_cutoff_needs_a_little_more_entropy() {
        // 512 * 0.043 = 22.016 is enough for alpha = 2^-22, 511 * 0.043 = 21.973 is not.
        assert!(proportion(512, 43, 22).is_some());
        assert_eq!(strict_proportion(512, 43, 22), None);
        // 511 * 0.044 = 22.484
        assert!(strict_proportion(512, 44, 22).is_some());
    }

    #[test]
    fn low_entropy_limit() {
        // P(X = W) = 2^-(W H) must not exceed 2^-20.
        // W = 1024: 0.019 * 1024 = 19.46, 0.020 * 1024 = 20.48.
        assert_eq!(proportion(1024, 19, 20), None);
        // P(X >= 1023) = 2^-20.48 * (1 + 1024 (2^0.02 - 1)) = 2^-20.48 * 15.3 > 2^-20
        assert_eq!(proportion(1024, 20, 20), Some(1024));
        // W = 512: 0.039 * 512 = 19.97, 0.040 * 512 = 20.48.
        assert_eq!(proportion(512, 39, 20), None);
        // P(X >= 511) = 2^-20.48 * (1 + 512 (2^0.04 - 1)) = 2^-20.48 * 15.4 > 2^-20
        assert_eq!(proportion(512, 40, 20), Some(512));
        // alpha = 2^-40: 0.078 * 512 = 39.94, 0.079 * 512 = 40.45.
        assert_eq!(proportion(512, 78, 40), None);
        assert!(proportion(512, 79, 40).is_some());
    }

    #[test]
    fn usable_in_constants() {
        const CUTOFF: Option<u32> = proportion(1024, 1000, 20);
        assert_eq!(CUTOFF, Some(589));
    }
}
