//! Simple and exponential moving averages.

use crate::error::Error;
use crate::math::FRAC_BITS;
use crate::ring::Ring;
use crate::sample::Sample;

/// Simple moving average over the last `N` samples (ring buffer).
///
/// The window sum is kept exactly in `i128` (at most `N * 2^32` in
/// magnitude), so it cannot overflow for any array size that fits in memory.
/// Averages are floor-rounded (toward negative infinity). `N == 0` is accepted
/// and yields an always-empty average.
///
/// RAM estimate: `8 * N` bytes for samples plus ~32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MovingAverage<const N: usize> {
    ring: Ring<N>,
    sum: i128,
}

impl<const N: usize> MovingAverage<N> {
    /// An empty moving average.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: Ring::new(),
            sum: 0,
        }
    }

    /// Adds a sample, evicting the oldest one when the window is full.
    pub fn push<S: Sample>(&mut self, sample: S) {
        if N == 0 {
            return;
        }
        let x = sample.to_i64();
        if let Some(old) = self.ring.push(x) {
            self.sum -= i128::from(old);
        }
        self.sum += i128::from(x);
    }

    /// Samples currently in the window (0..=N).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ring.len()
    }

    /// `true` when no sample is in the window.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ring.len() == 0
    }

    /// `true` when the window holds `N` samples (always `false` for `N == 0`).
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.ring.is_full()
    }

    /// Window capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Exact sum of the samples in the window.
    #[must_use]
    pub const fn sum(&self) -> i128 {
        self.sum
    }

    /// Average of the window, floor-rounded; `None` when empty.
    #[must_use]
    pub fn average(&self) -> Option<i64> {
        let n = i128::try_from(self.len()).ok().filter(|&n| n > 0)?;
        i64::try_from(self.sum.div_euclid(n)).ok()
    }

    /// Average of the window in Q16.16, floor-rounded; `None` when empty.
    #[must_use]
    pub fn average_q16(&self) -> Option<i64> {
        let n = i128::try_from(self.len()).ok().filter(|&n| n > 0)?;
        let scaled = self.sum.checked_mul(1i128 << FRAC_BITS)?;
        i64::try_from(scaled.div_euclid(n)).ok()
    }

    /// Empties the window.
    pub fn reset(&mut self) {
        self.ring.clear();
        self.sum = 0;
    }
}

impl<const N: usize> Default for MovingAverage<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Exponential moving average `s += alpha * (x - s)` in Q16.16.
///
/// `alpha_q16` ranges over `1..=65536` (`65536` = 1.0: output equals the
/// latest sample). The first sample initialises the state. Intermediates use
/// `i128`; the arithmetic right shift rounds toward negative infinity. From
/// above, the state converges exactly to a constant input (every step moves
/// at least 1 Q16 unit). From below, a step `alpha * d / 65536` (with `d` the
/// gap in Q16 units) is lost once it falls under 1 unit, so the state can
/// settle below a constant input by up to `ceil(65536 / alpha_q16) - 1` Q16
/// units: 0 for `alpha_q16 = 65536`, 65 (about 0.001) for `alpha_q16 =
/// 1000`, and almost one whole sample unit for `alpha_q16 = 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ema {
    alpha_q16: u32,
    state_q16: Option<i64>,
}

impl Ema {
    /// Creates an EMA with smoothing factor `alpha_q16 / 65536`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] unless `1 <= alpha_q16 <= 65536`.
    pub const fn new(alpha_q16: u32) -> Result<Self, Error> {
        if alpha_q16 == 0 || alpha_q16 > (1 << FRAC_BITS) {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            alpha_q16,
            state_q16: None,
        })
    }

    /// Smoothing factor in Q16.16.
    #[must_use]
    pub const fn alpha_q16(&self) -> u32 {
        self.alpha_q16
    }

    /// Adds a sample and returns the new state in Q16.16.
    pub fn push<S: Sample>(&mut self, sample: S) -> i64 {
        // |x| < 2^32 so x << 16 fits easily.
        let x_q16 = i128::from(sample.to_i64()) << FRAC_BITS;
        let next = match self.state_q16 {
            None => x_q16,
            Some(s) => {
                let s = i128::from(s);
                // |x - s| < 2^49, times alpha <= 2^16: < 2^65, fits i128.
                s + (((x_q16 - s) * i128::from(self.alpha_q16)) >> FRAC_BITS)
            }
        };
        // `next` lies between the previous state and x, so it fits i64.
        let next = i64::try_from(next).unwrap_or(0);
        self.state_q16 = Some(next);
        next
    }

    /// Current state in Q16.16, `None` before the first sample.
    #[must_use]
    pub const fn value_q16(&self) -> Option<i64> {
        self.state_q16
    }

    /// Forgets the state (alpha kept).
    pub fn reset(&mut self) {
        self.state_q16 = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{Ema, MovingAverage};
    use crate::Error;

    #[test]
    fn sma_window_of_four() {
        let mut m: MovingAverage<4> = MovingAverage::new();
        assert_eq!(m.average(), None);
        assert_eq!(m.average_q16(), None);
        for x in 1..=6i32 {
            m.push(x);
        }
        // Window holds 3, 4, 5, 6: sum 18, average 4.5.
        assert!(m.is_full());
        assert_eq!(m.len(), 4);
        assert_eq!(m.sum(), 18);
        assert_eq!(m.average(), Some(4));
        assert_eq!(m.average_q16(), Some(4 * 65_536 + 32_768));
        m.reset();
        assert!(m.is_empty());
        assert_eq!(m.sum(), 0);
    }

    #[test]
    fn sma_partial_window_and_negative_values() {
        let mut m: MovingAverage<8> = MovingAverage::default();
        m.push(-3i16);
        m.push(-4i16);
        // -3.5 -> floor -4; Q16: -3.5 * 65536 = -229376.
        assert_eq!(m.average(), Some(-4));
        assert_eq!(m.average_q16(), Some(-229_376));
        assert!(!m.is_full());
        assert_eq!(m.capacity(), 8);
    }

    #[test]
    fn sma_zero_capacity_is_always_empty() {
        let mut m: MovingAverage<0> = MovingAverage::new();
        m.push(5u8);
        assert_eq!(m.len(), 0);
        assert_eq!(m.average(), None);
        assert_eq!(m.sum(), 0);
        assert!(!m.is_full());
    }

    #[test]
    fn ema_rejects_bad_alpha() {
        assert_eq!(Ema::new(0), Err(Error::InvalidParameter));
        assert_eq!(Ema::new(65_537), Err(Error::InvalidParameter));
        assert!(Ema::new(65_536).is_ok());
        assert!(Ema::new(1).is_ok());
    }

    #[test]
    fn ema_half() {
        let mut e = Ema::new(32_768).unwrap();
        assert_eq!(e.value_q16(), None);
        assert_eq!(e.push(0i32), 0);
        assert_eq!(e.push(100i32), 50 << 16);
        assert_eq!(e.push(100i32), 75 << 16);
        e.reset();
        assert_eq!(e.value_q16(), None);
    }

    #[test]
    fn ema_alpha_one_tracks_input() {
        let mut e = Ema::new(65_536).unwrap();
        for x in [-5i32, 7, i32::MIN, i32::MAX] {
            assert_eq!(e.push(x), i64::from(x) << 16);
        }
    }

    #[test]
    fn ema_constant_input_is_stable() {
        let mut e = Ema::new(1_000).unwrap();
        for _ in 0..100 {
            e.push(-60i8);
        }
        assert_eq!(e.value_q16(), Some(-60 << 16));
    }
}
