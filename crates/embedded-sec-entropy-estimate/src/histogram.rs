use core::fmt;

use crate::bits::EntropyBits;
use crate::error::Error;
use crate::estimators::{self, ChiSquare, MinEntropyEstimate};

/// Streaming histogram of byte values.
///
/// Counts are `u64` and saturate (as does the total), so the histogram never
/// panics; saturation requires more than 2^64 - 1 bytes and is therefore not
/// reachable in practice.
///
/// RAM estimate: `256 * 8 + 8 = 2056` bytes. Prefer keeping one instance in a
/// `static` cell or on a task stack that has room for it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ByteHistogram {
    counts: [u64; 256],
    total: u64,
}

impl ByteHistogram {
    /// An empty histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counts: [0; 256],
            total: 0,
        }
    }

    /// Histogram of `data`.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut h = Self::new();
        h.update(data);
        h
    }

    /// Adds every byte of `data` (streaming; may be called repeatedly).
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.add(b);
        }
    }

    /// Adds one byte.
    pub fn add(&mut self, byte: u8) {
        // `usize::from(u8)` is always < 256, the array length.
        let c = &mut self.counts[usize::from(byte)];
        *c = c.saturating_add(1);
        self.total = self.total.saturating_add(1);
    }

    /// Removes one previously added byte (used by sliding windows).
    /// Saturates at zero instead of underflowing.
    pub(crate) fn remove(&mut self, byte: u8) {
        let c = &mut self.counts[usize::from(byte)];
        if *c > 0 {
            *c -= 1;
            self.total = self.total.saturating_sub(1);
        }
    }

    /// Clears all counts.
    pub fn reset(&mut self) {
        self.counts = [0; 256];
        self.total = 0;
    }

    /// Count of `byte`.
    #[must_use]
    pub fn count(&self, byte: u8) -> u64 {
        self.counts[usize::from(byte)]
    }

    /// All 256 counts, indexed by byte value.
    #[must_use]
    pub fn counts(&self) -> &[u64; 256] {
        &self.counts
    }

    /// Number of bytes added (saturating).
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// `true` when no byte has been added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Number of distinct byte values seen (0..=256).
    #[must_use]
    pub fn distinct(&self) -> usize {
        self.counts.iter().filter(|&&c| c != 0).count()
    }

    /// The most frequent byte value and its count; the smallest byte value wins
    /// ties. `None` when empty.
    #[must_use]
    pub fn most_common(&self) -> Option<(u8, u64)> {
        let mut best: Option<(u8, u64)> = None;
        for (b, &c) in (0..=255u8).zip(self.counts.iter()) {
            if c == 0 {
                continue;
            }
            match best {
                Some((_, bc)) if bc >= c => {}
                _ => best = Some((b, c)),
            }
        }
        best
    }

    /// Shannon entropy in bits per byte. See [`crate::shannon_entropy`].
    ///
    /// # Errors
    ///
    /// [`Error::EmptyInput`] when the histogram is empty.
    pub fn shannon_entropy(&self) -> Result<EntropyBits, Error> {
        estimators::shannon_from_counts(&self.counts, self.total)
    }

    /// Chi-square statistic against the uniform distribution.
    /// See [`crate::chi_square`].
    ///
    /// # Errors
    ///
    /// [`Error::EmptyInput`] when empty, [`Error::Overflow`] when the statistic
    /// does not fit (only for astronomically large totals).
    pub fn chi_square(&self) -> Result<ChiSquare, Error> {
        estimators::chi_square_from_counts(&self.counts, self.total)
    }

    /// Most-common-value min-entropy estimate. See [`crate::min_entropy_mcv`].
    ///
    /// # Errors
    ///
    /// [`Error::EmptyInput`] when the histogram is empty.
    pub fn min_entropy_mcv(&self) -> Result<MinEntropyEstimate, Error> {
        let (symbol, max_count) = self.most_common().ok_or(Error::EmptyInput)?;
        estimators::mcv_from_max(symbol, max_count, self.total)
    }
}

impl Default for ByteHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ByteHistogram {
    /// Summarises instead of printing 256 counts.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteHistogram")
            .field("total", &self.total)
            .field("distinct", &self.distinct())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::ByteHistogram;

    #[test]
    fn empty_histogram() {
        let h = ByteHistogram::new();
        assert!(h.is_empty());
        assert_eq!(h.total(), 0);
        assert_eq!(h.distinct(), 0);
        assert_eq!(h.most_common(), None);
        assert_eq!(h, ByteHistogram::default());
    }

    #[test]
    fn counts_and_streaming_updates_agree() {
        let data = b"hello, world";
        let whole = ByteHistogram::from_bytes(data);
        let mut parts = ByteHistogram::new();
        parts.update(&data[..5]);
        parts.update(&data[5..]);
        assert_eq!(whole, parts);
        assert_eq!(whole.count(b'l'), 3);
        assert_eq!(whole.count(b'o'), 2);
        assert_eq!(whole.total(), 12);
        // h e l o , space w r d
        assert_eq!(whole.distinct(), 9);
        assert_eq!(whole.most_common(), Some((b'l', 3)));
    }

    #[test]
    fn most_common_tie_prefers_smallest_value() {
        let h = ByteHistogram::from_bytes(&[9, 3, 9, 3]);
        assert_eq!(h.most_common(), Some((3, 2)));
    }

    #[test]
    fn remove_saturates_at_zero() {
        let mut h = ByteHistogram::from_bytes(&[1]);
        h.remove(1);
        h.remove(1);
        h.remove(2);
        assert!(h.is_empty());
        assert_eq!(h.count(1), 0);
    }

    #[test]
    fn reset_clears() {
        let mut h = ByteHistogram::from_bytes(&[1, 2, 3]);
        h.reset();
        assert!(h.is_empty());
        assert_eq!(h.distinct(), 0);
    }

    #[test]
    fn every_value_once() {
        let mut h = ByteHistogram::new();
        for b in 0..=255u8 {
            h.add(b);
        }
        assert_eq!(h.distinct(), 256);
        assert_eq!(h.most_common(), Some((0, 1)));
    }
}
