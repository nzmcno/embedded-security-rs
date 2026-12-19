//! Exact streaming count / min / max / mean / variance / RMS.

use crate::error::Error;
use crate::math::{isqrt_u128, FRAC_BITS};
use crate::sample::Sample;

const Q16: i128 = 1 << FRAC_BITS;
const Q16_U: u128 = 1 << FRAC_BITS;
const Q32_U: u128 = 1 << 32;

/// `floor(num * 2^16 / den)` without forming `num * 2^16` (`den > 0`).
fn div_floor_q16(num: u128, den: u128) -> Result<u128, Error> {
    if den == 0 {
        return Err(Error::Empty);
    }
    let q = num / den;
    let r = num % den;
    let hi = q.checked_mul(Q16_U).ok_or(Error::Overflow)?;
    // r < den; r * 2^16 only overflows when den > 2^112 (n > 2^56 samples).
    let lo = r.checked_mul(Q16_U).ok_or(Error::Overflow)? / den;
    hi.checked_add(lo).ok_or(Error::Overflow)
}

/// Exact streaming statistics over integer samples.
///
/// # Precision
///
/// The first sample `x0` is kept as a reference and the accumulators hold
/// **exact** sums of deviations `d = x - x0`: `S1 = Σd` (`i128`) and
/// `S2 = Σd²` (`u128`). Keeping deviations small (signals near their first
/// value) keeps every intermediate far from overflow.
///
/// - `mean_q16 = x0 * 2^16 + floor(S1 * 2^16 / n)`
/// - population variance `= (n * S2 - S1²) / n²`, floor-rounded to Q16.16
/// - sample variance `= (n * S2 - S1²) / (n (n - 1))`, floor-rounded to Q16.16
/// - std dev / RMS: floor integer square roots of Q32 values, giving Q16.16
///
/// # Overflow
///
/// Sum updates use checked arithmetic. If a sum would overflow, the
/// accumulator latches [`RunningStats::is_overflowed`]; count, min and max
/// stay valid while sum-based statistics return [`Error::Overflow`]. Variance
/// reports `Overflow` when `n * S2` exceeds `u128`; with deviations bounded by
/// `D` that needs `n * n * D * D >= 2^128`, i.e. roughly 2^48 samples of
/// full-scale `i16` deviations or 2^32 samples of full-scale `i32`/`u32`
/// deviations (estimates from bit widths). The count saturates at `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RunningStats {
    count: u64,
    min: i64,
    max: i64,
    reference: i64,
    sum: i128,
    sum_sq: u128,
    overflowed: bool,
}

impl RunningStats {
    /// An empty accumulator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: 0,
            min: 0,
            max: 0,
            reference: 0,
            sum: 0,
            sum_sq: 0,
            overflowed: false,
        }
    }

    /// Adds one sample.
    pub fn push<S: Sample>(&mut self, sample: S) {
        let x = sample.to_i64();
        if self.count == u64::MAX {
            // Cannot count further; freeze sums so ratios stay consistent.
            self.overflowed = true;
            return;
        }
        if self.count == 0 {
            self.reference = x;
            self.min = x;
            self.max = x;
        } else {
            self.min = self.min.min(x);
            self.max = self.max.max(x);
        }
        self.count += 1;
        if self.overflowed {
            return;
        }
        // |x|, |x0| < 2^32, so |d| < 2^33 and d² < 2^66.
        let d = i128::from(x) - i128::from(self.reference);
        let d_abs = d.unsigned_abs();
        match (self.sum.checked_add(d), self.sum_sq.checked_add(d_abs * d_abs)) {
            (Some(s1), Some(s2)) => {
                self.sum = s1;
                self.sum_sq = s2;
            }
            _ => self.overflowed = true,
        }
    }

    /// Adds every sample of `samples`.
    pub fn push_slice<S: Sample>(&mut self, samples: &[S]) {
        for &s in samples {
            self.push(s);
        }
    }

    /// Clears all state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Number of samples pushed (saturating).
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// `true` once a sum overflowed; sum-based statistics then return
    /// [`Error::Overflow`] until [`RunningStats::reset`].
    #[must_use]
    pub const fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Smallest sample, `None` when empty.
    #[must_use]
    pub const fn min(&self) -> Option<i64> {
        if self.count == 0 {
            None
        } else {
            Some(self.min)
        }
    }

    /// Largest sample, `None` when empty.
    #[must_use]
    pub const fn max(&self) -> Option<i64> {
        if self.count == 0 {
            None
        } else {
            Some(self.max)
        }
    }

    /// `max - min`, `None` when empty. Cannot overflow for 32-bit samples.
    #[must_use]
    pub fn peak_to_peak(&self) -> Option<i64> {
        if self.count == 0 {
            None
        } else {
            self.max.checked_sub(self.min)
        }
    }

    fn checked_state(&self) -> Result<i128, Error> {
        if self.count == 0 {
            return Err(Error::Empty);
        }
        if self.overflowed {
            return Err(Error::Overflow);
        }
        Ok(i128::from(self.count))
    }

    /// Exact sum of all samples.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when empty, [`Error::Overflow`] after overflow.
    pub fn sum(&self) -> Result<i128, Error> {
        let n = self.checked_state()?;
        i128::from(self.reference)
            .checked_mul(n)
            .and_then(|base| base.checked_add(self.sum))
            .ok_or(Error::Overflow)
    }

    /// Mean rounded toward negative infinity.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when empty, [`Error::Overflow`] after overflow.
    pub fn mean(&self) -> Result<i64, Error> {
        let n = self.checked_state()?;
        let m = i128::from(self.reference) + self.sum.div_euclid(n);
        i64::try_from(m).map_err(|_| Error::Overflow)
    }

    /// Mean in Q16.16, rounded toward negative infinity.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when empty, [`Error::Overflow`] after overflow.
    pub fn mean_q16(&self) -> Result<i64, Error> {
        let n = self.checked_state()?;
        let frac = self.sum.checked_mul(Q16).ok_or(Error::Overflow)?.div_euclid(n);
        let m = (i128::from(self.reference) * Q16)
            .checked_add(frac)
            .ok_or(Error::Overflow)?;
        i64::try_from(m).map_err(|_| Error::Overflow)
    }

    /// `n * S2 - S1²` (exact, non-negative by Cauchy–Schwarz).
    fn centered_numerator(&self, n: u128) -> Result<u128, Error> {
        let n_s2 = n.checked_mul(self.sum_sq).ok_or(Error::Overflow)?;
        let s1 = self.sum.unsigned_abs();
        let s1_sq = s1.checked_mul(s1).ok_or(Error::Overflow)?;
        Ok(n_s2.saturating_sub(s1_sq))
    }

    /// Population variance (divide by `n`) in Q16.16, floor-rounded.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when empty, [`Error::Overflow`] on overflow.
    pub fn population_variance_q16(&self) -> Result<u128, Error> {
        let n = self.checked_state()?.unsigned_abs();
        let c = self.centered_numerator(n)?;
        let den = n.checked_mul(n).ok_or(Error::Overflow)?;
        div_floor_q16(c, den)
    }

    /// Sample variance (divide by `n - 1`) in Q16.16, floor-rounded.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when empty, [`Error::NotEnoughSamples`] with one
    /// sample, [`Error::Overflow`] on overflow.
    pub fn sample_variance_q16(&self) -> Result<u128, Error> {
        let n = self.checked_state()?.unsigned_abs();
        if n < 2 {
            return Err(Error::NotEnoughSamples);
        }
        let c = self.centered_numerator(n)?;
        let den = n.checked_mul(n - 1).ok_or(Error::Overflow)?;
        div_floor_q16(c, den)
    }

    /// Population standard deviation in Q16.16: the floor square root of the
    /// floor-rounded Q16.16 variance. It can therefore be below the exact
    /// floor of the true value, by less than 2^-8 (worst case for variances
    /// under about 2^-16).
    ///
    /// # Errors
    ///
    /// As [`RunningStats::population_variance_q16`].
    pub fn std_dev_q16(&self) -> Result<u64, Error> {
        let v = self.population_variance_q16()?;
        // var_q16 * 2^16 = var * 2^32; its square root is std * 2^16.
        let v_q32 = v.checked_mul(Q16_U).ok_or(Error::Overflow)?;
        u64::try_from(isqrt_u128(v_q32)).map_err(|_| Error::Overflow)
    }

    /// Root mean square `sqrt(Σx² / n)` in Q16.16 (floor).
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when empty, [`Error::Overflow`] on overflow.
    pub fn rms_q16(&self) -> Result<u64, Error> {
        let n = self.checked_state()?;
        // Σx² = S2 + 2·x0·S1 + n·x0².
        let x0 = i128::from(self.reference);
        let s2 = i128::try_from(self.sum_sq).map_err(|_| Error::Overflow)?;
        let cross = x0
            .checked_mul(2)
            .and_then(|v| v.checked_mul(self.sum))
            .ok_or(Error::Overflow)?;
        let base = x0
            .checked_mul(x0)
            .and_then(|v| v.checked_mul(n))
            .ok_or(Error::Overflow)?;
        let total = s2
            .checked_add(cross)
            .and_then(|v| v.checked_add(base))
            .ok_or(Error::Overflow)?;
        // Mathematically non-negative.
        let total = u128::try_from(total).map_err(|_| Error::Overflow)?;
        let n = n.unsigned_abs();
        // floor(total * 2^32 / n) without overflowing the product.
        let q = total / n;
        let r = total % n;
        let ms_q32 = q
            .checked_mul(Q32_U)
            .and_then(|v| r.checked_mul(Q32_U).map(|rr| (v, rr / n)))
            .and_then(|(v, frac)| v.checked_add(frac))
            .ok_or(Error::Overflow)?;
        u64::try_from(isqrt_u128(ms_q32)).map_err(|_| Error::Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::RunningStats;
    use crate::Error;

    fn classic() -> RunningStats {
        let mut s = RunningStats::new();
        s.push_slice(&[2i16, 4, 4, 4, 5, 5, 7, 9]);
        s
    }

    #[test]
    fn empty() {
        let s = RunningStats::new();
        assert_eq!(s.count(), 0);
        assert_eq!(s.min(), None);
        assert_eq!(s.max(), None);
        assert_eq!(s.peak_to_peak(), None);
        assert_eq!(s.mean(), Err(Error::Empty));
        assert_eq!(s.mean_q16(), Err(Error::Empty));
        assert_eq!(s.population_variance_q16(), Err(Error::Empty));
        assert_eq!(s.sample_variance_q16(), Err(Error::Empty));
        assert_eq!(s.rms_q16(), Err(Error::Empty));
        assert_eq!(s.sum(), Err(Error::Empty));
        assert_eq!(s, RunningStats::default());
    }

    #[test]
    fn classic_dataset() {
        // Textbook data set: mean 5, population variance 4, std dev 2.
        let s = classic();
        assert_eq!(s.count(), 8);
        assert_eq!(s.min(), Some(2));
        assert_eq!(s.max(), Some(9));
        assert_eq!(s.peak_to_peak(), Some(7));
        assert_eq!(s.sum(), Ok(40));
        assert_eq!(s.mean(), Ok(5));
        assert_eq!(s.mean_q16(), Ok(5 << 16));
        // Deviations from x0 = 2: [0,2,2,2,3,3,5,7], S1 = 24, S2 = 104,
        // n*S2 - S1^2 = 832 - 576 = 256, / 64 = 4.
        assert_eq!(s.population_variance_q16(), Ok(4 << 16));
        assert_eq!(s.std_dev_q16(), Ok(2 << 16));
        // 256 / (8 * 7) = 32/7 = 4.571428...; floor(32/7 * 65536) = 299593.
        assert_eq!(s.sample_variance_q16(), Ok(299_593));
        // Σx² = 232, /8 = 29, sqrt(29) * 65536 = 352922.16 -> 352922.
        assert_eq!(s.rms_q16(), Ok(352_922));
    }

    #[test]
    fn single_sample() {
        let mut s = RunningStats::new();
        s.push(-7i8);
        assert_eq!(s.mean(), Ok(-7));
        assert_eq!(s.population_variance_q16(), Ok(0));
        assert_eq!(s.sample_variance_q16(), Err(Error::NotEnoughSamples));
        assert_eq!(s.rms_q16(), Ok(7 << 16));
        assert_eq!(s.peak_to_peak(), Some(0));
    }

    #[test]
    fn negative_mean_rounds_toward_negative_infinity() {
        let mut s = RunningStats::new();
        s.push_slice(&[-1i32, 0]);
        assert_eq!(s.mean(), Ok(-1));
        assert_eq!(s.mean_q16(), Ok(-(1 << 15)));
        let mut t = RunningStats::new();
        t.push_slice(&[-3i32, -1]);
        assert_eq!(t.mean_q16(), Ok(-2 << 16));
    }

    #[test]
    fn full_scale_u32_and_i32() {
        let mut s = RunningStats::new();
        s.push(0u32);
        s.push(u32::MAX);
        assert_eq!(s.peak_to_peak(), Some(i64::from(u32::MAX)));
        assert_eq!(s.sum(), Ok(i128::from(u32::MAX)));
        assert!(s.population_variance_q16().is_ok());
        let mut t = RunningStats::new();
        t.push(i32::MIN);
        t.push(i32::MAX);
        assert_eq!(t.peak_to_peak(), Some(i64::from(u32::MAX)));
        // mean = -0.5 -> floor -1.
        assert_eq!(t.mean(), Ok(-1));
        assert!(t.rms_q16().is_ok());
        assert!(!t.is_overflowed());
    }

    #[test]
    fn reset_clears() {
        let mut s = classic();
        s.reset();
        assert_eq!(s, RunningStats::new());
    }

    #[test]
    fn constant_signal_has_zero_variance() {
        let mut s = RunningStats::new();
        for _ in 0..1000 {
            s.push(-60i8); // e.g. a steady RSSI of -60 dBm
        }
        assert_eq!(s.population_variance_q16(), Ok(0));
        assert_eq!(s.std_dev_q16(), Ok(0));
        assert_eq!(s.mean_q16(), Ok(-60 << 16));
        assert_eq!(s.rms_q16(), Ok(60 << 16));
    }
}
