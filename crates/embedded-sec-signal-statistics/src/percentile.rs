//! Exact percentiles over a bounded sliding window.

use crate::error::Error;
use crate::ring::Ring;
use crate::sample::Sample;

/// Exact nearest-rank percentiles over the last `N` samples.
///
/// Keeps the window twice: in arrival order (ring buffer, to know which value
/// leaves) and sorted (for rank queries). Each push costs O(N) element moves
/// (binary search + shift); queries are O(1). This is exact, unlike streaming
/// sketches such as P², at the cost of `16 * N` bytes of RAM (estimate).
///
/// Nearest-rank definition: for `p` in `0..=100` and `n` samples,
/// `rank = max(1, ceil(p * n / 100))` and the result is the `rank`-th smallest
/// sample. Thus `p = 0` is the minimum, `p = 100` the maximum and the median of
/// an even-sized window is the lower middle value.
///
/// `N == 0` is accepted and the window is always empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WindowPercentile<const N: usize> {
    ring: Ring<N>,
    sorted: [i64; N],
    len: usize,
}

impl<const N: usize> WindowPercentile<N> {
    /// An empty window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: Ring::new(),
            sorted: [0; N],
            len: 0,
        }
    }

    /// Adds a sample, evicting the oldest one when the window is full.
    pub fn push<S: Sample>(&mut self, sample: S) {
        if N == 0 {
            return;
        }
        let x = sample.to_i64();
        if let Some(old) = self.ring.push(x) {
            self.remove_sorted(old);
        }
        self.insert_sorted(x);
    }

    fn remove_sorted(&mut self, old: i64) {
        let Some(active) = self.sorted.get_mut(..self.len) else {
            return;
        };
        if let Ok(i) = active.binary_search(&old) {
            // i < active.len(), so i + 1 <= len: the range is valid.
            active.copy_within(i + 1.., i);
            self.len -= 1;
        }
    }

    fn insert_sorted(&mut self, x: i64) {
        if self.len >= N {
            return;
        }
        let Some(active) = self.sorted.get(..self.len) else {
            return;
        };
        let pos = active.partition_point(|&v| v <= x);
        // len < N, so pos + 1 + (len - pos) = len + 1 <= N.
        self.sorted.copy_within(pos..self.len, pos + 1);
        if let Some(slot) = self.sorted.get_mut(pos) {
            *slot = x;
            self.len += 1;
        }
    }

    /// Samples currently in the window (0..=N).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when the window is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` when the window holds `N` samples.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.ring.is_full()
    }

    /// Window capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Nearest-rank percentile `percent` (0..=100) of the window.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] when `percent > 100`, [`Error::Empty`] when
    /// the window is empty.
    pub fn percentile(&self, percent: u8) -> Result<i64, Error> {
        if percent > 100 {
            return Err(Error::InvalidParameter);
        }
        if self.len == 0 {
            return Err(Error::Empty);
        }
        let scaled = usize::from(percent).saturating_mul(self.len);
        let rank = scaled.div_ceil(100).max(1);
        self.sorted.get(rank - 1).copied().ok_or(Error::Empty)
    }

    /// Median (nearest-rank 50th percentile; lower middle for even sizes).
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] when the window is empty.
    pub fn median(&self) -> Result<i64, Error> {
        self.percentile(50)
    }

    /// Smallest sample in the window.
    #[must_use]
    pub fn min(&self) -> Option<i64> {
        self.percentile(0).ok()
    }

    /// Largest sample in the window.
    #[must_use]
    pub fn max(&self) -> Option<i64> {
        self.percentile(100).ok()
    }

    /// The window's samples in ascending order.
    #[must_use]
    pub fn sorted(&self) -> &[i64] {
        self.sorted.get(..self.len).unwrap_or(&[])
    }

    /// Empties the window.
    pub fn reset(&mut self) {
        self.ring.clear();
        self.len = 0;
    }
}

impl<const N: usize> Default for WindowPercentile<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::WindowPercentile;
    use crate::Error;

    #[test]
    fn nearest_rank_over_one_to_ten() {
        let mut w: WindowPercentile<10> = WindowPercentile::new();
        // Push in scrambled order; ranks depend only on values.
        for x in [7i32, 3, 10, 1, 9, 2, 8, 4, 6, 5] {
            w.push(x);
        }
        assert!(w.is_full());
        assert_eq!(w.sorted(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(w.percentile(0), Ok(1));
        assert_eq!(w.percentile(50), Ok(5));
        assert_eq!(w.percentile(90), Ok(9));
        assert_eq!(w.percentile(91), Ok(10));
        assert_eq!(w.percentile(100), Ok(10));
        assert_eq!(w.median(), Ok(5));
        assert_eq!(w.percentile(101), Err(Error::InvalidParameter));
    }

    #[test]
    fn sliding_eviction_keeps_sorted_view_consistent() {
        let mut w: WindowPercentile<3> = WindowPercentile::default();
        for x in [5i16, 1, 3, 1, 9] {
            w.push(x);
        }
        // Last three pushed: 3, 1, 9.
        assert_eq!(w.sorted(), &[1, 3, 9]);
        assert_eq!(w.min(), Some(1));
        assert_eq!(w.max(), Some(9));
        assert_eq!(w.median(), Ok(3));
        w.push(1i16); // evicts 3
        assert_eq!(w.sorted(), &[1, 1, 9]);
    }

    #[test]
    fn duplicates_are_removed_once() {
        let mut w: WindowPercentile<2> = WindowPercentile::new();
        for x in [4u8, 4, 4, 2] {
            w.push(x);
        }
        assert_eq!(w.sorted(), &[2, 4]);
        assert_eq!(w.len(), 2);
    }

    #[test]
    fn empty_and_zero_capacity() {
        let w: WindowPercentile<4> = WindowPercentile::new();
        assert_eq!(w.median(), Err(Error::Empty));
        assert_eq!(w.min(), None);
        let mut z: WindowPercentile<0> = WindowPercentile::new();
        z.push(1u8);
        assert!(z.is_empty());
        assert_eq!(z.capacity(), 0);
        assert_eq!(z.percentile(50), Err(Error::Empty));
    }

    #[test]
    fn reset_clears() {
        let mut w: WindowPercentile<4> = WindowPercentile::new();
        w.push(3i32);
        w.reset();
        assert!(w.is_empty());
        w.push(8i32);
        assert_eq!(w.median(), Ok(8));
    }
}
