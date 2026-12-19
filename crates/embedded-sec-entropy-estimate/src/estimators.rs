//! Shannon entropy, chi-square and most-common-value min-entropy.

use core::fmt;

use crate::bits::EntropyBits;
use crate::error::Error;
use crate::fixed::{isqrt_u128, log2_q16, FRAC_BITS};
use crate::histogram::ByteHistogram;

/// `1.0` as a Q32 probability.
const Q32_ONE: u128 = 1 << 32;

/// Shannon entropy of `data` in bits per byte (0.0..=8.0).
///
/// Computed as `log2(N) - (1/N) * sum(c_i * log2(c_i))` with the fixed-point
/// logarithm from [`crate::fixed`]. Exact for: all-equal data (0.0), each byte
/// value equally often (8.0), any `2^k` equally frequent values (`k`). In
/// general the absolute error is estimated to be below `2^-12` bits.
///
/// This is the *empirical* (plug-in) entropy of the sample. It is biased low
/// for short inputs: e.g. 256 uniformly random bytes typically score about
/// 7.2 bits, not 8.
///
/// # Errors
///
/// [`Error::EmptyInput`] for an empty slice.
pub fn shannon_entropy(data: &[u8]) -> Result<EntropyBits, Error> {
    ByteHistogram::from_bytes(data).shannon_entropy()
}

/// Chi-square statistic of `data` against the uniform byte distribution.
///
/// # Errors
///
/// [`Error::EmptyInput`] for an empty slice.
pub fn chi_square(data: &[u8]) -> Result<ChiSquare, Error> {
    ByteHistogram::from_bytes(data).chi_square()
}

/// Most-common-value min-entropy estimate of `data`, treating each byte as one
/// 8-bit sample.
///
/// # Errors
///
/// [`Error::EmptyInput`] for an empty slice.
pub fn min_entropy_mcv(data: &[u8]) -> Result<MinEntropyEstimate, Error> {
    ByteHistogram::from_bytes(data).min_entropy_mcv()
}

pub(crate) fn shannon_from_counts(counts: &[u64; 256], total: u64) -> Result<EntropyBits, Error> {
    let log_n = log2_q16(total).ok_or(Error::EmptyInput)?;
    let mut acc: u128 = 0;
    for &c in counts {
        // c == 0 contributes nothing; log2(1) == 0.
        if c > 1 {
            if let Some(l) = log2_q16(c) {
                // c < 2^64 and l < 2^22: product < 2^86, sum of 256 < 2^94.
                acc = acc.saturating_add(u128::from(c) * u128::from(l));
            }
        }
    }
    let avg = acc / u128::from(total);
    let avg = u32::try_from(avg).unwrap_or(u32::MAX);
    let h = log_n
        .saturating_sub(avg)
        .min(EntropyBits::MAX_PER_BYTE.to_q16());
    Ok(EntropyBits::from_q16(h))
}

/// Chi-square goodness-of-fit statistic against the uniform distribution over
/// 256 byte values (255 degrees of freedom).
///
/// Computed exactly as `256 * sum(c_i^2) / N - N` (algebraically equal to
/// `sum((c_i - E)^2 / E)` with `E = N / 256`), floor-rounded to Q16.16.
///
/// Interpretation hints (textbook statistics, not a test verdict): for
/// uniformly random bytes the statistic has mean 255 and standard deviation
/// `sqrt(510)` ≈ 22.6; much larger values indicate a skewed distribution. The
/// approximation is only reasonable when every expected count `N / 256` is at
/// least about 5 (N >= 1280). No p-value is computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChiSquare {
    statistic_q16: u64,
    samples: u64,
}

impl ChiSquare {
    /// Degrees of freedom of the statistic (256 categories - 1).
    pub const DEGREES_OF_FREEDOM: u32 = 255;

    /// Statistic in Q16.16.
    #[must_use]
    pub const fn statistic_q16(&self) -> u64 {
        self.statistic_q16
    }

    /// Statistic rounded down to an integer.
    #[must_use]
    pub const fn statistic(&self) -> u64 {
        self.statistic_q16 >> FRAC_BITS
    }

    /// Number of bytes the statistic was computed from.
    #[must_use]
    pub const fn samples(&self) -> u64 {
        self.samples
    }
}

impl fmt::Display for ChiSquare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let frac = ((self.statistic_q16 & 0xFFFF) * 100) >> FRAC_BITS;
        write!(
            f,
            "chi-square {}.{:02} (df {}, n {})",
            self.statistic(),
            frac,
            Self::DEGREES_OF_FREEDOM,
            self.samples
        )
    }
}

pub(crate) fn chi_square_from_counts(counts: &[u64; 256], total: u64) -> Result<ChiSquare, Error> {
    if total == 0 {
        return Err(Error::EmptyInput);
    }
    let mut sum_sq: u128 = 0;
    for &c in counts {
        let c = u128::from(c);
        // c < 2^64 so c * c < 2^128: the multiplication cannot overflow,
        // the sum can.
        sum_sq = sum_sq.checked_add(c * c).ok_or(Error::Overflow)?;
    }
    // 256 * sum_sq in Q16.16 = sum_sq * 2^24.
    let scaled = sum_sq.checked_mul(1u128 << 24).ok_or(Error::Overflow)?;
    let n = u128::from(total);
    let quotient = scaled / n;
    // quotient >= N * 2^16 by Cauchy-Schwarz (sum c^2 >= N^2 / 256).
    let stat = quotient.saturating_sub(n << FRAC_BITS);
    let statistic_q16 = u64::try_from(stat).map_err(|_| Error::Overflow)?;
    Ok(ChiSquare {
        statistic_q16,
        samples: total,
    })
}

/// Most-common-value (MCV) min-entropy estimate.
///
/// Paraphrasing NIST SP 800-90B (January 2018) §6.3.1: with `L` samples and
/// `p̂` the relative frequency of the most common value, an upper bound on its
/// probability is `p_u = min(1, p̂ + 2.576 * sqrt(p̂ (1 - p̂) / (L - 1)))`
/// (2.576: z-value of a 99 % bound) and the min-entropy estimate is
/// `-log2(p_u)` bits per sample.
///
/// This is only the simple MCV estimator applied to supplied bytes. It is
/// **not** an SP 800-90B assessment (no IID testing, no other estimators, no
/// restart tests) and does not qualify a noise source.
///
/// Fixed point: probabilities are Q32 (`2^32` = 1.0), the square root is an
/// integer square root of a Q64 value, `2.576` is applied as `2576 / 1000`,
/// all divisions floor. With `L == 1` the variance term is defined as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MinEntropyEstimate {
    most_common: u8,
    max_count: u64,
    samples: u64,
    p_hat_q32: u64,
    p_upper_q32: u64,
    point: EntropyBits,
    bound: EntropyBits,
}

impl MinEntropyEstimate {
    /// The most common byte value (smallest value on ties).
    #[must_use]
    pub const fn most_common(&self) -> u8 {
        self.most_common
    }

    /// How often the most common value occurred.
    #[must_use]
    pub const fn max_count(&self) -> u64 {
        self.max_count
    }

    /// Number of samples (bytes).
    #[must_use]
    pub const fn samples(&self) -> u64 {
        self.samples
    }

    /// `p̂ = max_count / samples` as Q32 (`2^32` = 1.0).
    #[must_use]
    pub const fn p_hat_q32(&self) -> u64 {
        self.p_hat_q32
    }

    /// The 99 % upper bound `p_u` as Q32 (`2^32` = 1.0).
    #[must_use]
    pub const fn p_upper_q32(&self) -> u64 {
        self.p_upper_q32
    }

    /// `-log2(p̂)`: the plug-in estimate without the confidence bound.
    #[must_use]
    pub const fn point(&self) -> EntropyBits {
        self.point
    }

    /// `-log2(p_u)`: the conservative MCV estimate (the SP 800-90B §6.3.1 value).
    #[must_use]
    pub const fn bits_per_byte(&self) -> EntropyBits {
        self.bound
    }
}

/// `ceil(sqrt(n))`.
fn isqrt_ceil_u128(n: u128) -> u128 {
    let s = isqrt_u128(n);
    // s <= 2^64 for any u128 input, and here n <= 2^64 so s <= 2^32: no overflow.
    if s.saturating_mul(s) < n {
        s + 1
    } else {
        s
    }
}

/// `-log2(p)` for a Q32 probability `p` in `(0, 2^32]`, clamped to 0..=8 bits.
fn neg_log2_q32(p: u128) -> EntropyBits {
    let p64 = u64::try_from(p).unwrap_or(u64::MAX);
    match log2_q16(p64) {
        // log2(p_q32) - 32 = log2(p); negate. p <= 2^32 => log2 <= 32.
        Some(l) => {
            let h = (32u32 << FRAC_BITS).saturating_sub(l);
            EntropyBits::from_q16(h.min(EntropyBits::MAX_PER_BYTE.to_q16()))
        }
        // p == 0 cannot occur for byte data (p̂ >= 1/256); report the maximum.
        None => EntropyBits::MAX_PER_BYTE,
    }
}

pub(crate) fn mcv_from_max(
    most_common: u8,
    max_count: u64,
    total: u64,
) -> Result<MinEntropyEstimate, Error> {
    if total == 0 || max_count == 0 {
        return Err(Error::EmptyInput);
    }
    let l = u128::from(total);
    let m = u128::from(max_count.min(total));
    // p̂ in Q32, <= 2^32.
    // p̂ in Q32, <= 2^32 (floored: reported as the point estimate).
    let p_hat = ((m << 32) / l).min(Q32_ONE);
    // The bound rounds every fixed-point step up, so truncation can never
    // make p_u smaller (less conservative) than the exact SP 800-90B value:
    // p̂_up >= m/L >= p̂, hence m/L * (1 - m/L) <= p̂_up * (1 - p̂).
    let p_hat_up = (m << 32).div_ceil(l).min(Q32_ONE);
    let delta = if total > 1 {
        // Upper bound of p̂ (1 - p̂) in Q64 (<= 2^64), divided by L - 1.
        let var_q64 = (p_hat_up * (Q32_ONE - p_hat)).div_ceil(l - 1);
        let sd_q32 = isqrt_ceil_u128(var_q64);
        // 2.576 >= z(0.995) = 2.5758..., rounded up as well.
        (sd_q32 * 2576).div_ceil(1000)
    } else {
        0
    };
    let p_upper = (p_hat_up + delta).min(Q32_ONE);
    Ok(MinEntropyEstimate {
        most_common,
        max_count,
        samples: total,
        p_hat_q32: u64::try_from(p_hat).unwrap_or(u64::MAX),
        p_upper_q32: u64::try_from(p_upper).unwrap_or(u64::MAX),
        point: neg_log2_q32(p_hat),
        bound: neg_log2_q32(p_upper),
    })
}

#[cfg(test)]
mod tests {
    use super::{chi_square, min_entropy_mcv, shannon_entropy};
    use crate::{EntropyBits, Error};

    /// Tolerance for non-exact fixed-point results: 0.001 bit ≈ 66 Q16 units.
    const TOL_Q16: i64 = 66;

    fn close(actual: EntropyBits, expected_q16: i64) -> bool {
        (i64::from(actual.to_q16()) - expected_q16).abs() <= TOL_Q16
    }

    fn all_values() -> [u8; 256] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn empty_input_is_an_error() {
        assert_eq!(shannon_entropy(&[]), Err(Error::EmptyInput));
        assert_eq!(chi_square(&[]), Err(Error::EmptyInput));
        assert_eq!(min_entropy_mcv(&[]), Err(Error::EmptyInput));
    }

    #[test]
    fn shannon_all_zero_is_exactly_zero() {
        assert_eq!(shannon_entropy(&[0u8; 4096]), Ok(EntropyBits::ZERO));
        assert_eq!(shannon_entropy(&[0xAA]), Ok(EntropyBits::ZERO));
    }

    #[test]
    fn shannon_each_value_once_is_exactly_eight() {
        assert_eq!(shannon_entropy(&all_values()), Ok(EntropyBits::MAX_PER_BYTE));
    }

    #[test]
    fn shannon_each_value_k_times_is_exactly_eight() {
        // H = log2(256k) - log2(k) = 8 exactly with the mantissa property.
        let mut data = [0u8; 256 * 3];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        assert_eq!(shannon_entropy(&data), Ok(EntropyBits::MAX_PER_BYTE));
    }

    #[test]
    fn shannon_two_equal_symbols_is_exactly_one() {
        // H = log2(2k) - log2(k) = 1 exactly; k = 3 is not a power of two.
        let data = [0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF];
        assert_eq!(shannon_entropy(&data), Ok(EntropyBits::from_q16(1 << 16)));
    }

    #[test]
    fn shannon_four_equal_symbols_is_exactly_two() {
        let data = [1u8, 2, 3, 4, 1, 2, 3, 4];
        assert_eq!(shannon_entropy(&data), Ok(EntropyBits::from_q16(2 << 16)));
    }

    #[test]
    fn shannon_one_to_three_within_tolerance() {
        // H(1/4, 3/4) = 2 - (3/4) log2 3 = 0.811278... -> 53167.9 in Q16.
        let h = shannon_entropy(&[7, 9, 9, 9]).unwrap();
        assert!(close(h, 53_168), "got {}", h.to_q16());
    }

    #[test]
    fn shannon_counts_1_2_3_4_within_tolerance() {
        // H = 1.846439... bits -> 121008.4 in Q16 (hand/calculator derivation:
        // -sum p log2 p with p = 0.1, 0.2, 0.3, 0.4).
        let data = [1u8, 2, 2, 3, 3, 3, 4, 4, 4, 4];
        let h = shannon_entropy(&data).unwrap();
        assert!(close(h, 121_008), "got {}", h.to_q16());
    }

    #[test]
    fn chi_square_uniform_is_zero_and_constant_is_255n() {
        let u = chi_square(&all_values()).unwrap();
        assert_eq!(u.statistic_q16(), 0);
        assert_eq!(u.samples(), 256);
        let c = chi_square(&[0u8; 1000]).unwrap();
        // 256 * N^2 / N - N = 255 N.
        assert_eq!(c.statistic(), 255 * 1000);
        assert_eq!(c.statistic_q16(), (255 * 1000) << 16);
    }

    #[test]
    fn chi_square_single_byte() {
        // N = 1: 256 * 1 / 1 - 1 = 255.
        assert_eq!(chi_square(&[42]).unwrap().statistic(), 255);
    }

    #[test]
    fn chi_square_two_symbols() {
        // counts 2,2 N=4: 256 * 8 / 4 - 4 = 508.
        assert_eq!(chi_square(&[1, 2, 1, 2]).unwrap().statistic_q16(), 508 << 16);
    }

    #[test]
    fn mcv_constant_data_is_zero() {
        let e = min_entropy_mcv(&[5u8; 100]).unwrap();
        assert_eq!(e.most_common(), 5);
        assert_eq!(e.max_count(), 100);
        assert_eq!(e.p_hat_q32(), 1 << 32);
        assert_eq!(e.p_upper_q32(), 1 << 32);
        assert_eq!(e.point(), EntropyBits::ZERO);
        assert_eq!(e.bits_per_byte(), EntropyBits::ZERO);
    }

    #[test]
    fn mcv_single_sample() {
        let e = min_entropy_mcv(&[9]).unwrap();
        assert_eq!(e.bits_per_byte(), EntropyBits::ZERO);
        assert_eq!(e.samples(), 1);
    }

    #[test]
    fn mcv_each_value_once() {
        let e = min_entropy_mcv(&all_values()).unwrap();
        // p̂ = 1/256 exactly -> point = 8 exactly.
        assert_eq!(e.p_hat_q32(), 1 << 24);
        assert_eq!(e.point(), EntropyBits::MAX_PER_BYTE);
        // p̂(1-p̂)/(L-1) = (1/256)(255/256)/255 = 2^-16 exactly, sqrt = 2^-8.
        // delta = ceil(2^24 * 2576 / 1000) = ceil(43218108.416) = 43218109,
        // p_u = 2^24 + 43218109 = 59995325 (Q32).
        assert_eq!(e.p_upper_q32(), 59_995_325);
        // -log2(3.576 / 256) = 8 - log2(3.576) = 6.161653... -> 403810.1 Q16.
        assert!(close(e.bits_per_byte(), 403_810), "got {}", e.bits_per_byte().to_q16());
    }

    #[test]
    fn mcv_bound_rounds_up() {
        // 3 samples, most common value twice: p = 2/3.
        // p̂ = floor(2^33 / 3) = 2863311530, p̂_up = 2863311531.
        // p(1-p) upper bound = 2863311531 * (2^32 - 2863311530)
        //   = 2863311531 * 1431655766 = 4099276463210437746 (Q64),
        // / (L - 1) = 2 -> 2049638231605218873 (exact).
        // isqrt = 1431655765 (1431655765^2 = 2049638229457735225 < n), so the
        // ceiling is 1431655766.
        let e = min_entropy_mcv(&[7, 7, 8]).unwrap();
        assert_eq!(e.p_hat_q32(), 2_863_311_530);
        // delta = ceil(1431655766 * 2576 / 1000) = ceil(3687945253.216) =
        // 3687945254; p̂_up + delta exceeds 2^32, so p_u saturates at 1.
        assert_eq!(e.p_upper_q32(), 1 << 32);
        assert_eq!(e.bits_per_byte(), EntropyBits::ZERO);
    }

    #[test]
    fn isqrt_ceil_values() {
        assert_eq!(super::isqrt_ceil_u128(0), 0);
        assert_eq!(super::isqrt_ceil_u128(1), 1);
        assert_eq!(super::isqrt_ceil_u128(2), 2);
        assert_eq!(super::isqrt_ceil_u128(4), 2);
        assert_eq!(super::isqrt_ceil_u128(5), 3);
        assert_eq!(super::isqrt_ceil_u128(1 << 48), 1 << 24);
        assert_eq!(super::isqrt_ceil_u128((1 << 48) + 1), (1 << 24) + 1);
    }

    #[test]
    fn mcv_two_samples_bound_saturates_at_one() {
        // p̂ = 0.5, sd = sqrt(0.25 / 1) = 0.5, p_u = min(1, 0.5 + 1.288) = 1.
        let e = min_entropy_mcv(&[0, 1]).unwrap();
        assert_eq!(e.point(), EntropyBits::from_q16(1 << 16));
        assert_eq!(e.p_upper_q32(), 1 << 32);
        assert_eq!(e.bits_per_byte(), EntropyBits::ZERO);
    }

    #[test]
    fn mcv_bound_never_exceeds_point() {
        let data = b"The quick brown fox jumps over the lazy dog";
        let e = min_entropy_mcv(data).unwrap();
        assert!(e.bits_per_byte() <= e.point());
        assert!(e.point() <= EntropyBits::MAX_PER_BYTE);
    }
}
