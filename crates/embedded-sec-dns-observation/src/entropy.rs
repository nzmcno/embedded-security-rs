//! Integer-only Shannon entropy estimate for short labels.
//!
//! This is an **advisory heuristic**: long, random-looking labels are common in
//! CDNs, DNSSEC-related names and anti-tracking schemes, and a determined
//! encoder can keep entropy low. It is not a tunnelling or malware detector.

/// Upper bound on the number of octets considered (keeps the O(n²) count
/// bounded; DNS labels are at most 63 octets).
pub const MAX_ENTROPY_INPUT: usize = 255;

/// Number of fractional bits of [`log2_q10`].
const FRAC_BITS: u32 = 10;

/// `floor(log2(x) × 1024)`, or at most one less (see *Error bound*), computed
/// with integers only (`x ≥ 1`). Returns 0 for `x == 0`.
///
/// Integer part from the bit length; fractional bits by repeated squaring of
/// the normalised mantissa `y ∈ [1, 2)` held in Q16: each squaring doubles
/// `log2(y)`, and when `y ≥ 2` the next fractional bit is 1 and `y` is halved.
///
/// # Error bound (hand-derived, followup-02)
///
/// Write `x = 2^int · Y`, `Y ∈ [1, 2)`, `L = log2(Y)`, and let `F` be the
/// returned fractional part (`result − 1024·int`).
///
/// 1. For `x < 2^17` (`int ≤ 16`) the initial shift is exact: `y₀ = Y · 2^16`.
/// 2. Invariant: `2^16 ≤ y < 2^17` before and after every iteration. If
///    `y ≥ 2^16`, then `⌊y²/2^16⌋ ≥ 2^16`. If that is `≥ 2^17`, then `⌊·/2⌋ ≥ 2^16`.
/// 3. Each floor acts on a value of at least `2^16` units, so it lowers `log2(y)`
///    by `η ∈ [0, −log2(1 − 2^-16)) ⊂ [0, 2.2016e-5)`. An iteration has at most
///    two floors, so `ηₖ < 4.404e-5`.
/// 4. Read `yₖ` as the real value `y / 2^16` after iteration `k`, and `bₖ` as the
///    bit taken in iteration `k = 1..=10` (weight `2^(10−k)` in `F`). Then
///    `log2(yₖ) = 2·log2(yₖ₋₁) − bₖ − ηₖ` with `log2(y₀) = L`. Unrolling gives
///    `1024·L = F + log2(y₁₀) + Σₖ ηₖ·2^(10−k)`, with `log2(y₁₀) ∈ [0, 1)` by
///    the invariant and `Σₖ ηₖ·2^(10−k) < 4.404e-5 · 1023 < 0.0451`.
///
/// Hence `1024·log2(x) − 1.0451 < log2_q10(x) ≤ 1024·log2(x)` for
/// `1 ≤ x < 2^17`. The result equals `⌊1024·log2(x)⌋` whenever the fractional
/// part of `1024·log2(x)` is at least 0.0451. Otherwise it may be one less.
///
/// Consequence: `log2_q10` is strictly increasing on `1..=255`. The smallest
/// true step there is `1024·log2(255/254) ≈ 5.80` LSB, which is far more than the
/// error width of 1.0451 LSB. (For `x ≥ 2^17` the initial shift also
/// truncates; the result is still `≤ 1024·log2(x)`.)
pub(crate) fn log2_q10(x: u32) -> u32 {
    if x == 0 {
        return 0;
    }
    let int = 31 - x.leading_zeros();
    // y = x / 2^int in Q16, i.e. in [65536, 131072).
    let mut y: u64 = (u64::from(x) << 16) >> int;
    let mut frac: u32 = 0;
    for bit in (0..FRAC_BITS).rev() {
        y = (y * y) >> 16; // y < 2^17, so y*y < 2^34: no overflow.
        if y >= 1 << 17 {
            y >>= 1;
            frac |= 1 << bit;
        }
    }
    (int << FRAC_BITS) | frac
}

/// Shannon entropy of the octet distribution of `label`, in hundredths of a
/// bit per octet (centibits), rounded down. Only the first
/// [`MAX_ENTROPY_INPUT`] octets are considered.
///
/// `H = log2(n) − (1/n) Σ cᵢ·log2(cᵢ)` where `cᵢ` are the octet counts.
///
/// Hand-derived examples: 16 distinct octets → `log2 16 = 4` → 400;
/// a single repeated octet → 0; two octets 16 times each → 1 bit → 100.
#[must_use]
pub fn label_entropy_centibits(label: &[u8]) -> u16 {
    let data = label.get(..MAX_ENTROPY_INPUT).unwrap_or(label);
    let Ok(n) = u32::try_from(data.len()) else {
        return 0;
    };
    if n == 0 {
        return 0;
    }
    let mut sum: u64 = 0;
    for (i, &b) in data.iter().enumerate() {
        let seen_before = data.get(..i).is_some_and(|prefix| prefix.contains(&b));
        if seen_before {
            continue;
        }
        let count = data.iter().filter(|&&x| x == b).count();
        let count = u32::try_from(count).unwrap_or(n);
        sum = sum.saturating_add(u64::from(count) * u64::from(log2_q10(count)));
    }
    let h_q10 = u64::from(log2_q10(n)).saturating_sub(sum / u64::from(n));
    u16::try_from(h_q10 * 100 / (1 << FRAC_BITS)).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log2_exact_powers_of_two() {
        assert_eq!(log2_q10(0), 0);
        assert_eq!(log2_q10(1), 0);
        assert_eq!(log2_q10(2), 1024);
        assert_eq!(log2_q10(16), 4 * 1024);
        assert_eq!(log2_q10(1 << 31), 31 * 1024);
    }

    #[test]
    fn log2_non_powers_are_close() {
        // Hand-computed references, 1024·log2(x):
        //   log2(3)   = ln 3 / ln 2            = 1.5849625  -> 1622.962
        //   log2(5)   = ln 5 / ln 2            = 2.3219281  -> 2377.654
        //   log2(10)  = 1 + log2(5)            = 3.3219281  -> 3401.654
        //   log2(63)  = 6 + ln(1 - 1/64)/ln 2  = 5.9772799  -> 6120.735
        //   log2(100) = 2·log2(10)             = 6.6438562  -> 6803.309
        //   log2(255) = 8 + ln(1 - 1/256)/ln 2 = 7.9943534  -> 8186.218
        // The bound in the `log2_q10` docs puts the result in
        // (ref − 1.0451, ref], so it is ⌊ref⌋ or ⌊ref⌋ − 1. Every fraction above is
        // ≥ 0.0451, so the bound actually pins ⌊ref⌋. The test still allows the
        // one-LSB tolerance.
        let cases: [(u32, u32); 6] = [
            (3, 1622),
            (5, 2377),
            (10, 3401),
            (63, 6120),
            (100, 6803),
            (255, 8186),
        ];
        for (x, floor_ref) in cases {
            let v = log2_q10(x);
            assert!(
                (floor_ref - 1..=floor_ref).contains(&v),
                "log2_q10({x}) = {v}, expected {}..={floor_ref}",
                floor_ref - 1
            );
        }
        assert!(log2_q10(u32::MAX) <= 32 * 1024);
    }

    #[test]
    fn log2_within_derived_bound_over_label_range() {
        // Checks the hand-derived bound against `f64::log2` (host test, std available).
        // A 1e-6 margin absorbs f64 rounding in the reference.
        for x in 1..=255u32 {
            let reference = 1024.0 * f64::from(x).log2();
            let v = f64::from(log2_q10(x));
            assert!(v <= reference + 1e-6, "x = {x}: {v} > {reference}");
            assert!(v > reference - 1.0451 - 1e-6, "x = {x}: {v} too far below {reference}");
        }
    }

    #[test]
    fn log2_monotonic_over_label_range() {
        // Non-strict monotonicity needs only "computed ≤ true" plus a true step above 1.0451.
        // Strict monotonicity is proven in the `log2_q10` docs: the minimum true step,
        // 5.80 LSB at x = 254, is larger than the error width of 1.0451 LSB.
        for x in 1..255u32 {
            let (a, b) = (log2_q10(x), log2_q10(x + 1));
            assert!(a <= b, "non-monotonic at {x}: {a} > {b}");
            assert!(a < b, "not strictly increasing at {x}: {a} = {b}");
        }
    }

    #[test]
    fn entropy_known_answers() {
        assert_eq!(label_entropy_centibits(b""), 0);
        assert_eq!(label_entropy_centibits(b"a"), 0);
        assert_eq!(label_entropy_centibits(&[b'a'; 20]), 0);
        assert_eq!(label_entropy_centibits(b"abcdefghijklmnop"), 400);
        let mut two = [b'a'; 32];
        for b in two.iter_mut().skip(16) {
            *b = b'b';
        }
        assert_eq!(label_entropy_centibits(&two), 100);
    }

    #[test]
    fn entropy_input_is_capped() {
        let long = [b'z'; 1000];
        assert_eq!(label_entropy_centibits(&long), 0);
    }
}
