//! Histogram with caller-supplied bin edges and counts.

use crate::error::Error;
use crate::sample::Sample;

/// Histogram over caller-supplied, strictly increasing `edges` with
/// caller-supplied `counts` storage (`counts.len() == edges.len() + 1`).
///
/// Bins: `(-inf, e0)`, `[e0, e1)`, ..., `[e_last, +inf)`. Bin 0 is the
/// underflow bin and the last bin the overflow bin, so every sample lands in
/// exactly one bin. Counts are `u32` and saturate. Lookup is a binary search:
/// O(log edges).
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct EdgeHistogram<'a> {
    edges: &'a [i64],
    counts: &'a mut [u32],
    total: u64,
}

impl<'a> EdgeHistogram<'a> {
    /// Validates the edges, zeroes `counts` and returns the histogram.
    ///
    /// # Errors
    ///
    /// [`Error::LengthMismatch`] unless `counts.len() == edges.len() + 1`;
    /// [`Error::InvalidEdges`] unless edges are strictly increasing.
    pub fn new(edges: &'a [i64], counts: &'a mut [u32]) -> Result<Self, Error> {
        let expected = edges.len().checked_add(1).ok_or(Error::LengthMismatch)?;
        if counts.len() != expected {
            return Err(Error::LengthMismatch);
        }
        let increasing = edges.windows(2).all(|w| match w {
            [a, b] => a < b,
            _ => true,
        });
        if !increasing {
            return Err(Error::InvalidEdges);
        }
        counts.fill(0);
        Ok(Self {
            edges,
            counts,
            total: 0,
        })
    }

    /// Bin index a value falls into (`0..=edges.len()`).
    #[must_use]
    pub fn bin_of(&self, value: i64) -> usize {
        self.edges.partition_point(|&e| e <= value)
    }

    /// Adds a sample and returns its bin index.
    pub fn push<S: Sample>(&mut self, sample: S) -> usize {
        let bin = self.bin_of(sample.to_i64());
        if let Some(c) = self.counts.get_mut(bin) {
            *c = c.saturating_add(1);
        }
        self.total = self.total.saturating_add(1);
        bin
    }

    /// Adds every sample of `samples`.
    pub fn push_slice<S: Sample>(&mut self, samples: &[S]) {
        for &s in samples {
            self.push(s);
        }
    }

    /// Per-bin counts.
    #[must_use]
    pub fn counts(&self) -> &[u32] {
        &*self.counts
    }

    /// The edges supplied at construction.
    #[must_use]
    pub fn edges(&self) -> &[i64] {
        self.edges
    }

    /// Samples added (saturating).
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Zeroes all counts.
    pub fn reset(&mut self) {
        self.counts.fill(0);
        self.total = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::EdgeHistogram;
    use crate::Error;

    #[test]
    fn bins_follow_half_open_intervals() {
        let edges = [0i64, 10, 20];
        let mut counts = [7u32; 4];
        let mut h = EdgeHistogram::new(&edges, &mut counts).unwrap();
        assert_eq!(h.counts(), &[0, 0, 0, 0]);
        assert_eq!(h.push(-5i32), 0);
        assert_eq!(h.push(0i32), 1);
        assert_eq!(h.push(9i32), 1);
        assert_eq!(h.push(10i32), 2);
        assert_eq!(h.push(20i32), 3);
        assert_eq!(h.push(100i32), 3);
        assert_eq!(h.counts(), &[1, 2, 1, 2]);
        assert_eq!(h.total(), 6);
        assert_eq!(h.edges(), &[0, 10, 20]);
        h.reset();
        assert_eq!(h.counts(), &[0, 0, 0, 0]);
        assert_eq!(h.total(), 0);
    }

    #[test]
    fn no_edges_means_one_bin() {
        let mut counts = [0u32; 1];
        let mut h = EdgeHistogram::new(&[], &mut counts).unwrap();
        h.push_slice(&[i32::MIN, 0, i32::MAX]);
        assert_eq!(h.counts(), &[3]);
    }

    #[test]
    fn validation() {
        let mut c3 = [0u32; 3];
        assert_eq!(
            EdgeHistogram::new(&[0, 10, 20], &mut c3).err(),
            Some(Error::LengthMismatch)
        );
        let mut c4 = [0u32; 4];
        assert_eq!(
            EdgeHistogram::new(&[0, 10, 10], &mut c4).err(),
            Some(Error::InvalidEdges)
        );
        let mut c4b = [0u32; 4];
        assert_eq!(
            EdgeHistogram::new(&[0, 20, 10], &mut c4b).err(),
            Some(Error::InvalidEdges)
        );
    }
}
