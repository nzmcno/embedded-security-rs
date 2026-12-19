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

/// `floor(log2(x) × 1024)` computed with integers only (`x ≥ 1`); returns 0
/// for `x == 0`.
///
/// Integer part from the bit length; fractional bits by repeated squaring of
/// the normalised mantissa `y ∈ [1, 2)` held in Q16: each squaring doubles
/// `log2(y)`, and when `y ≥ 2` the next fractional bit is 1 and `y` is halved.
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
        // log2(3) = 1.5849625 -> x1024 = 1622.96; allow truncation error.
        let v = log2_q10(3);
        assert!((1620..=1624).contains(&v), "{v}");
        // log2(10) = 3.32193 -> 3401.7
        let v = log2_q10(10);
        assert!((3398..=3402).contains(&v), "{v}");
        // monotonic over the label-length range
        for x in 1..255u32 {
            assert!(log2_q10(x) < log2_q10(x + 1));
        }
        assert!(log2_q10(u32::MAX) <= 32 * 1024);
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
