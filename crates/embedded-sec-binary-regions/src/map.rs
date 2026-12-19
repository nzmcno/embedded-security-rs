//! Fixed-capacity sorted map of non-overlapping regions.

use crate::{Error, Region};

/// A sorted set of non-empty, pairwise non-overlapping regions with
/// capacity `N`, stored inline (no heap).
///
/// Insertion keeps the entries sorted by offset (O(N) shift); lookup of the
/// region containing an offset is a binary search (O(log N)).
///
/// RAM estimate: `size_of::<Region>() * N + size_of::<usize>()`, about
/// `48 * N + 8` bytes on 64-bit hosts (estimate, not measured).
#[derive(Debug, Clone)]
pub struct RegionMap<const N: usize> {
    slots: [Region; N],
    len: usize,
}

impl<const N: usize> RegionMap<N> {
    /// Creates an empty map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [Region::ZERO; N],
            len: 0,
        }
    }

    /// Number of stored regions.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no region is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of regions.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Stored regions, sorted by offset.
    #[must_use]
    pub fn as_slice(&self) -> &[Region] {
        self.slots.get(..self.len).unwrap_or(&[])
    }

    /// Iterates over the stored regions in offset order.
    pub fn iter(&self) -> core::slice::Iter<'_, Region> {
        self.as_slice().iter()
    }

    /// Region at `index` in offset order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Region> {
        self.as_slice().get(index)
    }

    /// Inserts `region`, keeping the map sorted. Returns its index.
    ///
    /// Adjacent regions are allowed; overlapping ones are not.
    ///
    /// # Errors
    ///
    /// - [`Error::EmptyRegion`] for a zero-length region;
    /// - [`Error::Overlap`] if it shares a byte with a stored region;
    /// - [`Error::CapacityExceeded`] if the map is full.
    pub fn insert(&mut self, region: Region) -> Result<usize, Error> {
        if region.is_empty() {
            return Err(Error::EmptyRegion);
        }
        let stored = self.as_slice();
        // First index whose offset is >= region.offset().
        let pos = stored.partition_point(|r| r.offset() < region.offset());
        if let Some(prev) = pos.checked_sub(1).and_then(|i| stored.get(i)) {
            if prev.overlaps(&region) {
                return Err(Error::Overlap);
            }
        }
        if let Some(next) = stored.get(pos) {
            if next.overlaps(&region) {
                return Err(Error::Overlap);
            }
        }
        if self.len >= N {
            return Err(Error::CapacityExceeded);
        }
        // Shift [pos, len] right by one; slot `len` is a spare slot (len < N).
        let Some(window) = self.slots.get_mut(pos..=self.len) else {
            return Err(Error::CapacityExceeded);
        };
        window.rotate_right(1);
        if let Some(first) = window.first_mut() {
            *first = region;
        }
        self.len += 1;
        Ok(pos)
    }

    /// Removes and returns the region at `index`.
    pub fn remove(&mut self, index: usize) -> Option<Region> {
        if index >= self.len {
            return None;
        }
        let window = self.slots.get_mut(index..self.len)?;
        let removed = *window.first()?;
        window.rotate_left(1);
        if let Some(last) = window.last_mut() {
            *last = Region::ZERO;
        }
        self.len -= 1;
        Some(removed)
    }

    /// Removes every region.
    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut().take(self.len) {
            *slot = Region::ZERO;
        }
        self.len = 0;
    }

    /// Index of the region containing `offset`, found by binary search.
    #[must_use]
    pub fn find_index(&self, offset: u64) -> Option<usize> {
        let stored = self.as_slice();
        // First index whose offset is > `offset`; the candidate precedes it.
        let after = stored.partition_point(|r| r.offset() <= offset);
        let candidate = after.checked_sub(1)?;
        let region = stored.get(candidate)?;
        if region.contains_offset(offset) {
            Some(candidate)
        } else {
            None
        }
    }

    /// The region containing `offset`, found by binary search.
    #[must_use]
    pub fn find(&self, offset: u64) -> Option<&Region> {
        self.find_index(offset).and_then(|i| self.get(i))
    }
}

impl<const N: usize> Default for RegionMap<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const N: usize> IntoIterator for &'a RegionMap<N> {
    type Item = &'a Region;
    type IntoIter = core::slice::Iter<'a, Region>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RegionKind;

    fn r(offset: u64, len: u64) -> Region {
        Region::new(offset, len, RegionKind::Partition).unwrap()
    }

    fn offsets<const N: usize>(m: &RegionMap<N>) -> std::vec::Vec<u64> {
        m.iter().map(Region::offset).collect()
    }

    #[test]
    fn insert_keeps_sorted_order() {
        let mut m = RegionMap::<4>::new();
        assert_eq!(m.insert(r(0x9000, 0x1000)), Ok(0));
        assert_eq!(m.insert(r(0x1000, 0x1000)), Ok(0));
        assert_eq!(m.insert(r(0x5000, 0x1000)), Ok(1));
        assert_eq!(m.insert(r(0xA000, 0x10)), Ok(3));
        assert_eq!(offsets(&m), [0x1000, 0x5000, 0x9000, 0xA000]);
        assert_eq!(m.insert(r(0x20000, 1)), Err(Error::CapacityExceeded));
    }

    #[test]
    fn insert_rejects_overlap_and_empty_accepts_adjacent() {
        let mut m = RegionMap::<8>::new();
        m.insert(r(10, 10)).unwrap();
        assert_eq!(m.insert(r(19, 1)), Err(Error::Overlap));
        assert_eq!(m.insert(r(5, 6)), Err(Error::Overlap));
        assert_eq!(m.insert(r(10, 1)), Err(Error::Overlap));
        assert_eq!(m.insert(r(0, 100)), Err(Error::Overlap));
        assert_eq!(m.insert(r(15, 0)), Err(Error::EmptyRegion));
        assert_eq!(m.insert(r(20, 5)), Ok(1));
        assert_eq!(m.insert(r(5, 5)), Ok(0));
        assert_eq!(offsets(&m), [5, 10, 20]);
    }

    #[test]
    fn find_at_boundaries() {
        let mut m = RegionMap::<4>::new();
        m.insert(r(10, 10)).unwrap();
        m.insert(r(30, 5)).unwrap();
        assert_eq!(m.find(9), None);
        assert_eq!(m.find(10).map(Region::offset), Some(10));
        assert_eq!(m.find(19).map(Region::offset), Some(10));
        assert_eq!(m.find(20), None);
        assert_eq!(m.find(29), None);
        assert_eq!(m.find_index(34), Some(1));
        assert_eq!(m.find(35), None);
        assert_eq!(m.find(u64::MAX), None);
    }

    #[test]
    fn find_near_u64_max() {
        let mut m = RegionMap::<2>::new();
        m.insert(Region::new(u64::MAX - 1, 1, RegionKind::Data).unwrap())
            .unwrap();
        assert_eq!(m.find_index(u64::MAX - 1), Some(0));
        assert_eq!(m.find_index(u64::MAX), None);
        assert_eq!(m.find_index(0), None);
    }

    #[test]
    fn remove_and_clear() {
        let mut m = RegionMap::<3>::new();
        m.insert(r(0, 1)).unwrap();
        m.insert(r(1, 1)).unwrap();
        m.insert(r(2, 1)).unwrap();
        assert_eq!(m.remove(3), None);
        assert_eq!(m.remove(1).map(|x| x.offset()), Some(1));
        assert_eq!(offsets(&m), [0, 2]);
        assert_eq!(m.find(1), None);
        assert_eq!(m.insert(r(1, 1)), Ok(1));
        m.clear();
        assert!(m.is_empty());
        assert_eq!(m.remove(0), None);
    }

    #[test]
    fn zero_capacity_map() {
        let mut m = RegionMap::<0>::new();
        assert_eq!(m.insert(r(0, 1)), Err(Error::CapacityExceeded));
        assert_eq!(m.find(0), None);
        assert_eq!(m.capacity(), 0);
    }
}
