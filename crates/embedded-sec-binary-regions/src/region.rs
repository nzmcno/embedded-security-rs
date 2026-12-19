//! The [`Region`] value type and the checked slicing helper.

use crate::{Error, Label, RegionKind};

/// A half-open byte range `[offset, offset + len)` inside a binary image.
///
/// Invariants (enforced by the constructors, fields are private):
///
/// - `offset + len <= u64::MAX`, so [`Region::end`] never overflows;
/// - the alignment requirement is non-zero (`1` = no requirement).
///
/// Regions are plain `Copy` values (about 48 bytes, estimate) and carry an
/// optional [`Label`], a [`RegionKind`] and an alignment requirement used by
/// [`validate_regions`](crate::validate_regions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Region {
    offset: u64,
    len: u64,
    align: u32,
    kind: RegionKind,
    label: Label,
}

impl Region {
    /// The empty region at offset 0 (kind [`RegionKind::Unknown`], no label).
    ///
    /// Useful to initialise output buffers, e.g. `[Region::ZERO; 16]`.
    pub const ZERO: Self = Self {
        offset: 0,
        len: 0,
        align: 1,
        kind: RegionKind::Unknown,
        label: Label::EMPTY,
    };

    /// Creates a region with no label and no alignment requirement.
    ///
    /// Zero-length regions are allowed (they are reported by validation
    /// unless the policy permits them).
    ///
    /// # Errors
    ///
    /// [`Error::OffsetOverflow`] if `offset + len` exceeds `u64::MAX`.
    pub const fn new(offset: u64, len: u64, kind: RegionKind) -> Result<Self, Error> {
        if offset.checked_add(len).is_none() {
            return Err(Error::OffsetOverflow);
        }
        Ok(Self {
            offset,
            len,
            align: 1,
            kind,
            label: Label::EMPTY,
        })
    }

    /// Returns a copy with the given label.
    #[must_use]
    pub const fn with_label(self, label: Label) -> Self {
        Self { label, ..self }
    }

    /// Returns a copy with the given kind.
    #[must_use]
    pub const fn with_kind(self, kind: RegionKind) -> Self {
        Self { kind, ..self }
    }

    /// Returns a copy that requires `offset` to be a multiple of `align`.
    ///
    /// Any non-zero value is accepted (not only powers of two).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAlignment`] if `align` is zero.
    pub const fn with_alignment(self, align: u32) -> Result<Self, Error> {
        if align == 0 {
            return Err(Error::InvalidAlignment);
        }
        Ok(Self { align, ..self })
    }

    /// Start offset (inclusive).
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Returns `true` for a zero-length region.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// End offset (exclusive). Never overflows (construction invariant).
    #[must_use]
    pub const fn end(&self) -> u64 {
        // Invariant: offset + len <= u64::MAX, so saturation never triggers.
        self.offset.saturating_add(self.len)
    }

    /// Offset of the last byte (inclusive), or `None` for an empty region.
    #[must_use]
    pub const fn last(&self) -> Option<u64> {
        if self.len == 0 {
            None
        } else {
            // end >= len >= 1
            Some(self.end().saturating_sub(1))
        }
    }

    /// Region kind.
    #[must_use]
    pub const fn kind(&self) -> RegionKind {
        self.kind
    }

    /// Region label (possibly empty).
    #[must_use]
    pub const fn label(&self) -> &Label {
        &self.label
    }

    /// Alignment requirement for the start offset (`1` = none).
    #[must_use]
    pub const fn alignment(&self) -> u32 {
        self.align
    }

    /// Returns `true` if `offset` lies inside the region. Always `false` for
    /// an empty region.
    #[must_use]
    pub const fn contains_offset(&self, offset: u64) -> bool {
        offset >= self.offset && offset < self.end()
    }

    /// Returns `true` if `other` lies entirely within `self`.
    ///
    /// An empty `other` is contained when its offset lies in
    /// `[self.offset(), self.end()]` (inclusive end).
    #[must_use]
    pub const fn contains_region(&self, other: &Region) -> bool {
        other.offset >= self.offset && other.end() <= self.end()
    }

    /// Returns `true` if both regions are non-empty and share at least one byte.
    #[must_use]
    pub const fn overlaps(&self, other: &Region) -> bool {
        self.len != 0 && other.len != 0 && self.offset < other.end() && other.offset < self.end()
    }

    /// Returns `true` if both regions are non-empty and one ends exactly where
    /// the other starts.
    #[must_use]
    pub const fn is_adjacent_to(&self, other: &Region) -> bool {
        self.len != 0
            && other.len != 0
            && (self.end() == other.offset || other.end() == self.offset)
    }

    /// The shared byte range of two overlapping regions, as an unlabelled
    /// region of kind [`RegionKind::Unknown`], or `None` if they do not overlap.
    #[must_use]
    pub const fn intersection(&self, other: &Region) -> Option<Region> {
        if !self.overlaps(other) {
            return None;
        }
        let start = if self.offset > other.offset {
            self.offset
        } else {
            other.offset
        };
        let a_end = self.end();
        let b_end = other.end();
        let end = if a_end < b_end { a_end } else { b_end };
        // overlaps() guarantees start < end.
        Some(Region {
            offset: start,
            len: end.saturating_sub(start),
            align: 1,
            kind: RegionKind::Unknown,
            label: Label::EMPTY,
        })
    }

    /// Returns `true` if the start offset satisfies the alignment requirement.
    #[must_use]
    pub const fn is_aligned(&self) -> bool {
        // Widening u32 -> u64 is lossless. align >= 1 by invariant.
        match self.offset.checked_rem(self.align as u64) {
            Some(rem) => rem == 0,
            None => false,
        }
    }

    /// Returns `true` if the whole region lies within an image of
    /// `image_len` bytes.
    #[must_use]
    pub const fn fits_in(&self, image_len: u64) -> bool {
        self.end() <= image_len
    }

    /// Borrows the region's bytes from `image`.
    ///
    /// Returns `None` if the region does not fit in `image`, or if its offset
    /// or length cannot be represented as `usize` on this target (for
    /// example offsets above 4 GiB on 32-bit Xtensa or Arm targets).
    #[must_use]
    pub fn slice<'a>(&self, image: &'a [u8]) -> Option<&'a [u8]> {
        slice_range(image, self.offset, self.len)
    }
}

/// Borrows `image[offset .. offset + len]` with checked `u64` → `usize`
/// conversion and checked addition.
///
/// Returns `None` instead of panicking when the range is out of bounds or
/// not representable on this target.
#[must_use]
pub fn slice_range(image: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    let end = start.checked_add(len)?;
    image.get(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(offset: u64, len: u64) -> Region {
        Region::new(offset, len, RegionKind::Data).unwrap()
    }

    #[test]
    fn new_checks_overflow_at_u64_edges() {
        assert_eq!(
            Region::new(u64::MAX, 1, RegionKind::Data),
            Err(Error::OffsetOverflow)
        );
        assert_eq!(
            Region::new(1, u64::MAX, RegionKind::Data),
            Err(Error::OffsetOverflow)
        );
        let edge = Region::new(u64::MAX, 0, RegionKind::Data).unwrap();
        assert_eq!(edge.end(), u64::MAX);
        assert_eq!(edge.last(), None);
        let full = Region::new(0, u64::MAX, RegionKind::Data).unwrap();
        assert_eq!(full.end(), u64::MAX);
        assert_eq!(full.last(), Some(u64::MAX - 1));
        let top = Region::new(u64::MAX - 1, 1, RegionKind::Data).unwrap();
        assert_eq!(top.last(), Some(u64::MAX - 1));
        assert!(top.contains_offset(u64::MAX - 1));
        assert!(!top.contains_offset(u64::MAX));
    }

    #[test]
    fn contains_offset_boundaries() {
        let a = r(10, 5);
        assert!(!a.contains_offset(9));
        assert!(a.contains_offset(10));
        assert!(a.contains_offset(14));
        assert!(!a.contains_offset(15));
        assert!(!r(10, 0).contains_offset(10));
    }

    #[test]
    fn contains_region_cases() {
        let a = r(10, 10);
        assert!(a.contains_region(&r(10, 10)));
        assert!(a.contains_region(&r(12, 3)));
        assert!(!a.contains_region(&r(9, 2)));
        assert!(!a.contains_region(&r(19, 2)));
        assert!(a.contains_region(&r(20, 0)));
        assert!(!a.contains_region(&r(21, 0)));
    }

    #[test]
    fn overlap_and_adjacency() {
        let a = r(0, 10);
        assert!(a.overlaps(&r(9, 1)));
        assert!(!a.overlaps(&r(10, 1)));
        assert!(a.is_adjacent_to(&r(10, 1)));
        assert!(r(10, 1).is_adjacent_to(&a));
        assert!(!a.is_adjacent_to(&r(11, 1)));
        // Empty regions neither overlap nor touch.
        assert!(!a.overlaps(&r(5, 0)));
        assert!(!a.is_adjacent_to(&r(10, 0)));
        assert!(!r(5, 0).overlaps(&r(5, 0)));
    }

    #[test]
    fn intersection_cases() {
        let a = r(0, 10);
        let i = a.intersection(&r(5, 10)).unwrap();
        assert_eq!((i.offset(), i.len()), (5, 5));
        let j = r(5, 10).intersection(&a).unwrap();
        assert_eq!((j.offset(), j.len()), (5, 5));
        let k = a.intersection(&r(2, 3)).unwrap();
        assert_eq!((k.offset(), k.len()), (2, 3));
        assert!(a.intersection(&r(10, 5)).is_none());
        let top = Region::new(u64::MAX - 4, 4, RegionKind::Code).unwrap();
        let t = top
            .intersection(&Region::new(u64::MAX - 2, 2, RegionKind::Code).unwrap())
            .unwrap();
        assert_eq!((t.offset(), t.end()), (u64::MAX - 2, u64::MAX));
    }

    #[test]
    fn alignment() {
        assert_eq!(r(0, 1).with_alignment(0), Err(Error::InvalidAlignment));
        assert!(r(0x1000, 1).with_alignment(0x1000).unwrap().is_aligned());
        assert!(!r(0x1001, 1).with_alignment(0x1000).unwrap().is_aligned());
        assert!(r(12, 1).with_alignment(3).unwrap().is_aligned());
        // 2^64 - 1 = (2^32 - 1)(2^32 + 1), so u64::MAX is a multiple of u32::MAX.
        assert!(r(u64::MAX, 0).with_alignment(u32::MAX).unwrap().is_aligned());
        assert!(!r(u64::MAX - 1, 0).with_alignment(u32::MAX).unwrap().is_aligned());
        assert!(r(7, 1).is_aligned());
    }

    #[test]
    fn slice_range_checks() {
        let img = [1u8, 2, 3, 4, 5];
        assert_eq!(slice_range(&img, 1, 3), Some(&img[1..4]));
        assert_eq!(slice_range(&img, 0, 5), Some(&img[..]));
        assert_eq!(slice_range(&img, 5, 0), Some(&img[5..5]));
        assert_eq!(slice_range(&img, 4, 2), None);
        assert_eq!(slice_range(&img, 6, 0), None);
        assert_eq!(slice_range(&img, u64::MAX, 0), None);
        assert_eq!(slice_range(&img, 1, u64::MAX), None);
        assert_eq!(r(2, 2).slice(&img), Some(&img[2..4]));
        assert_eq!(r(2, 4).slice(&img), None);
    }

    #[test]
    fn fits_in_edges() {
        assert!(r(0, 10).fits_in(10));
        assert!(!r(0, 11).fits_in(10));
        assert!(r(10, 0).fits_in(10));
        assert!(!r(11, 0).fits_in(10));
    }

    #[test]
    fn builders_keep_geometry() {
        let l = Label::new("app").unwrap();
        let a = r(4, 4).with_label(l).with_kind(RegionKind::Code);
        assert_eq!(a.label(), &l);
        assert_eq!(a.kind(), RegionKind::Code);
        assert_eq!((a.offset(), a.len()), (4, 4));
    }
}
