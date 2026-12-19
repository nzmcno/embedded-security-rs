//! RSSI histogram with caller-configured bucket edges.

use crate::Error;

/// `B` strictly increasing bucket lower bounds in dBm.
///
/// Bucket `i` covers `[lower[i], lower[i + 1])`; the last bucket covers
/// `[lower[B - 1], +∞)`. Samples below `lower[0]` are counted separately as
/// "below range". `B` must be at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistogramEdges<const B: usize> {
    lower: [i8; B],
}

impl<const B: usize> HistogramEdges<B> {
    /// Validates the lower bounds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidHistogramEdges`] if `B == 0` or the bounds are not
    /// strictly increasing.
    pub fn new(lower_bounds: [i8; B]) -> Result<Self, Error> {
        if B == 0 {
            return Err(Error::InvalidHistogramEdges);
        }
        let increasing = lower_bounds.windows(2).all(|pair| match pair {
            [a, b] => a < b,
            _ => false,
        });
        if increasing {
            Ok(Self {
                lower: lower_bounds,
            })
        } else {
            Err(Error::InvalidHistogramEdges)
        }
    }

    /// The validated lower bounds.
    #[must_use]
    pub const fn lower_bounds(&self) -> &[i8; B] {
        &self.lower
    }

    /// Index of the bucket containing `value`, or `None` if it is below the
    /// first lower bound.
    #[must_use]
    pub fn bucket_of(&self, value: i8) -> Option<usize> {
        // Bounds are strictly increasing, so the last bound <= value is the
        // bucket's lower bound.
        self.lower.iter().rposition(|&bound| bound <= value)
    }
}

/// Per-channel histogram counts for [`HistogramEdges<B>`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Histogram<const B: usize> {
    below_range: u32,
    counts: [u32; B],
}

impl<const B: usize> Default for Histogram<B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const B: usize> Histogram<B> {
    /// Creates an all-zero histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            below_range: 0,
            counts: [0; B],
        }
    }

    /// Counts `value` in the bucket selected by `edges` (saturating).
    pub fn record(&mut self, edges: &HistogramEdges<B>, value: i8) {
        match edges.bucket_of(value) {
            Some(index) => {
                if let Some(count) = self.counts.get_mut(index) {
                    *count = count.saturating_add(1);
                }
            }
            None => self.below_range = self.below_range.saturating_add(1),
        }
    }

    /// Count per bucket, in bucket order.
    #[must_use]
    pub const fn counts(&self) -> &[u32; B] {
        &self.counts
    }

    /// Number of samples below the first lower bound.
    #[must_use]
    pub const fn below_range(&self) -> u32 {
        self.below_range
    }

    /// Sum of all buckets including "below range".
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts
            .iter()
            .fold(u64::from(self.below_range), |acc, &c| {
                acc.saturating_add(u64::from(c))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_non_increasing_edges() {
        assert_eq!(
            HistogramEdges::<0>::new([]),
            Err(Error::InvalidHistogramEdges)
        );
        assert_eq!(
            HistogramEdges::new([-80, -80]),
            Err(Error::InvalidHistogramEdges)
        );
        assert_eq!(
            HistogramEdges::new([-70, -80]),
            Err(Error::InvalidHistogramEdges)
        );
        assert!(HistogramEdges::new([-80]).is_ok());
        assert!(HistogramEdges::new([i8::MIN, -1, 0, i8::MAX]).is_ok());
    }

    #[test]
    fn boundary_values_land_in_bucket_with_equal_lower_bound() {
        let e = HistogramEdges::new([-90, -80, -70]).unwrap();
        assert_eq!(e.bucket_of(-91), None);
        assert_eq!(e.bucket_of(-90), Some(0));
        assert_eq!(e.bucket_of(-81), Some(0));
        assert_eq!(e.bucket_of(-80), Some(1));
        assert_eq!(e.bucket_of(-70), Some(2));
        assert_eq!(e.bucket_of(0), Some(2));
        assert_eq!(e.bucket_of(i8::MIN), None);
    }

    #[test]
    fn record_counts_and_totals() {
        let e = HistogramEdges::new([-90, -80, -70]).unwrap();
        let mut h = Histogram::new();
        for v in [-100, -90, -85, -80, -50, -50] {
            h.record(&e, v);
        }
        assert_eq!(h.below_range(), 1);
        assert_eq!(h.counts(), &[2, 1, 2]);
        assert_eq!(h.total(), 6);
    }

    #[test]
    fn record_saturates() {
        let e = HistogramEdges::new([-90]).unwrap();
        let mut h = Histogram::new();
        h.counts = [u32::MAX];
        h.record(&e, -10);
        assert_eq!(h.counts(), &[u32::MAX]);
    }
}
