//! Integer streaming statistics.
//!
//! [`LevelStats`] keeps exact integer moments (`n`, `Σx`, `Σx²`) of bounded
//! `i16` samples. Welford's update is designed to avoid cancellation in
//! floating point; with bounded integer samples the exact moments give the
//! same result with no rounding drift and no floats. All intermediate values
//! are evaluated in `i128`/`u128`, which cannot overflow for
//! `n ≤ u32::MAX` and `|x| ≤ 32768` (largest product < 2⁹⁵).

/// Streaming count, minimum, maximum, mean, variance and standard deviation
/// of `i16` samples (dBm or dB), without floating point.
///
/// Fixed-point outputs use hundredths ("centi") of the sample unit. When the
/// sample count reaches `u32::MAX`, further samples are ignored and
/// [`is_saturated`](Self::is_saturated) returns `true`; all outputs then
/// describe the first `u32::MAX` samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelStats {
    count: u32,
    min: i16,
    max: i16,
    sum: i64,
    sum_sq: u64,
    saturated: bool,
}

impl Default for LevelStats {
    fn default() -> Self {
        Self::new()
    }
}

impl LevelStats {
    /// Creates an empty accumulator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: 0,
            min: i16::MAX,
            max: i16::MIN,
            sum: 0,
            sum_sq: 0,
            saturated: false,
        }
    }

    /// Adds one sample.
    pub fn push(&mut self, sample: i16) {
        let Some(next_count) = self.count.checked_add(1) else {
            self.saturated = true;
            return;
        };
        let x = i64::from(sample);
        let magnitude = x.unsigned_abs();
        // Bounds (see module docs) make these exact; saturation is a
        // belt-and-braces guard, never reached for count <= u32::MAX.
        self.sum = self.sum.saturating_add(x);
        self.sum_sq = self
            .sum_sq
            .saturating_add(magnitude.saturating_mul(magnitude));
        self.count = next_count;
        if sample < self.min {
            self.min = sample;
        }
        if sample > self.max {
            self.max = sample;
        }
    }

    /// Number of samples accumulated (at most `u32::MAX`).
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// `true` once a sample was dropped because the count reached `u32::MAX`.
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated
    }

    /// Smallest sample, or `None` when empty.
    #[must_use]
    pub const fn min(&self) -> Option<i16> {
        if self.count == 0 {
            None
        } else {
            Some(self.min)
        }
    }

    /// Largest sample, or `None` when empty.
    #[must_use]
    pub const fn max(&self) -> Option<i16> {
        if self.count == 0 {
            None
        } else {
            Some(self.max)
        }
    }

    /// Sum of all samples.
    #[must_use]
    pub const fn sum(&self) -> i64 {
        self.sum
    }

    /// Arithmetic mean × 100, rounded half away from zero, or `None` when
    /// empty. Example: `-5050` means -50.50.
    #[must_use]
    pub fn mean_centi(&self) -> Option<i32> {
        if self.count == 0 {
            return None;
        }
        let num = i128::from(self.sum).checked_mul(100)?;
        let q = div_round_half_away(num, i128::from(self.count))?;
        i32::try_from(q).ok()
    }

    /// Population variance × 100 (unit², rounded half up), or `None` when
    /// empty. Example: `25` means 0.25.
    #[must_use]
    pub fn variance_centi(&self) -> Option<u64> {
        self.scaled_variance(100)
    }

    /// Population standard deviation × 100 (unit), or `None` when empty.
    ///
    /// Computed as `⌊√v⌋` where `v` is the population variance × 10 000,
    /// rounded half up. Example: `50` means 0.50.
    #[must_use]
    pub fn std_dev_centi(&self) -> Option<u32> {
        let v = self.scaled_variance(10_000)?;
        u32::try_from(isqrt_u64(v)).ok()
    }

    /// `(n·Σx² − (Σx)²) · scale / n²`, rounded half up.
    fn scaled_variance(&self, scale: u128) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let n = u128::from(self.count);
        let sum_abs = u128::from(self.sum.unsigned_abs());
        let n_sum_sq = n.checked_mul(u128::from(self.sum_sq))?;
        let sum_squared = sum_abs.checked_mul(sum_abs)?;
        // Non-negative by the Cauchy–Schwarz inequality; saturate defensively.
        let numerator = n_sum_sq.saturating_sub(sum_squared).checked_mul(scale)?;
        let denominator = n.checked_mul(n)?;
        let rounded = numerator.checked_add(denominator / 2)? / denominator;
        u64::try_from(rounded).ok()
    }
}

/// `num / den` rounded half away from zero; `None` if `den <= 0`.
fn div_round_half_away(num: i128, den: i128) -> Option<i128> {
    if den <= 0 {
        return None;
    }
    let half = den / 2;
    if num >= 0 {
        Some(num.checked_add(half)? / den)
    } else {
        let magnitude = num.checked_neg()?.checked_add(half)? / den;
        magnitude.checked_neg()
    }
}

/// Integer square root: the largest `r` with `r * r <= v`.
///
/// Bisection over `[0, 2³²)`; exactly 32 iterations, no panics.
fn isqrt_u64(v: u64) -> u64 {
    let mut lo: u64 = 0; // invariant: lo * lo <= v
    let mut hi: u64 = 1 << 32; // invariant: hi * hi > v (2^64 > u64::MAX)
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if mid.checked_mul(mid).is_some_and(|sq| sq <= v) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_returns_none() {
        let s = LevelStats::new();
        assert_eq!(s.count(), 0);
        assert_eq!(s.min(), None);
        assert_eq!(s.max(), None);
        assert_eq!(s.mean_centi(), None);
        assert_eq!(s.variance_centi(), None);
        assert_eq!(s.std_dev_centi(), None);
        assert!(!s.is_saturated());
    }

    #[test]
    fn single_sample_has_zero_variance() {
        let mut s = LevelStats::new();
        s.push(-70);
        assert_eq!(s.min(), Some(-70));
        assert_eq!(s.max(), Some(-70));
        assert_eq!(s.mean_centi(), Some(-7000));
        assert_eq!(s.variance_centi(), Some(0));
        assert_eq!(s.std_dev_centi(), Some(0));
    }

    #[test]
    fn hand_derived_two_samples() {
        // {-50, -51}: n = 2, Σx = -101, Σx² = 2500 + 2601 = 5101.
        // n·Σx² − (Σx)² = 10202 − 10201 = 1.
        // variance = 1 / n² = 0.25 -> 25 centi; std dev = 0.5 -> 50 centi.
        // mean = -50.5 -> -5050 centi.
        let mut s = LevelStats::new();
        s.push(-50);
        s.push(-51);
        assert_eq!(s.sum(), -101);
        assert_eq!(s.mean_centi(), Some(-5050));
        assert_eq!(s.variance_centi(), Some(25));
        assert_eq!(s.std_dev_centi(), Some(50));
    }

    #[test]
    fn hand_derived_three_samples() {
        // {-60, -70, -80}: mean -70; deviations 10, 0, -10;
        // population variance = 200 / 3 = 66.666… -> 6666.67 centi -> 6667.
        // std dev = sqrt(66.666…) = 8.1649… -> v = 666_666.67 -> 666_667,
        // ⌊√666_667⌋ = 816 (816² = 665_856, 817² = 667_489).
        let mut s = LevelStats::new();
        for x in [-60, -70, -80] {
            s.push(x);
        }
        assert_eq!(s.mean_centi(), Some(-7000));
        assert_eq!(s.variance_centi(), Some(6667));
        assert_eq!(s.std_dev_centi(), Some(816));
    }

    #[test]
    fn mean_rounds_half_away_from_zero() {
        // {-1, -2}: mean -1.5 -> -150 exactly; {-1, -1, -2}: -1.333… -> -133.
        let mut s = LevelStats::new();
        s.push(-1);
        s.push(-2);
        assert_eq!(s.mean_centi(), Some(-150));
        s.push(-1);
        // Σx = -4, n = 3: -400 / 3 = -133.33 -> -133.
        assert_eq!(s.mean_centi(), Some(-133));
        let mut p = LevelStats::new();
        // {1, 0, 0}: 100 / 3 = 33.33 -> 33; {2, 0, 0}: 66.67 -> 67.
        p.push(2);
        p.push(0);
        p.push(0);
        assert_eq!(p.mean_centi(), Some(67));
    }

    #[test]
    fn extreme_samples_do_not_overflow() {
        let mut s = LevelStats::new();
        for _ in 0..1000 {
            s.push(i16::MIN);
            s.push(i16::MAX);
        }
        assert_eq!(s.min(), Some(i16::MIN));
        assert_eq!(s.max(), Some(i16::MAX));
        assert!(s.mean_centi().is_some());
        assert!(s.variance_centi().is_some());
        assert!(s.std_dev_centi().is_some());
    }

    #[test]
    fn saturation_freezes_accumulator() {
        let mut s = LevelStats::new();
        s.count = u32::MAX - 1;
        s.push(-10);
        assert_eq!(s.count(), u32::MAX);
        assert!(!s.is_saturated());
        let before = s;
        s.push(-90);
        assert!(s.is_saturated());
        assert_eq!(s.count(), before.count());
        assert_eq!(s.sum(), before.sum());
        assert_eq!(s.min(), before.min());
    }

    #[test]
    fn isqrt_boundaries() {
        assert_eq!(isqrt_u64(0), 0);
        assert_eq!(isqrt_u64(1), 1);
        assert_eq!(isqrt_u64(3), 1);
        assert_eq!(isqrt_u64(4), 2);
        assert_eq!(isqrt_u64(2500), 50);
        assert_eq!(isqrt_u64(2499), 49);
        assert_eq!(isqrt_u64(u64::MAX), u64::from(u32::MAX));
    }

    #[test]
    fn div_round_rejects_non_positive_denominator() {
        assert_eq!(div_round_half_away(10, 0), None);
        assert_eq!(div_round_half_away(10, -1), None);
        assert_eq!(div_round_half_away(5, 2), Some(3));
        assert_eq!(div_round_half_away(-5, 2), Some(-3));
        assert_eq!(div_round_half_away(4, 3), Some(1));
    }
}
