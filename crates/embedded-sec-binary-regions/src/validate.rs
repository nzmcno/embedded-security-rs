//! Validation of a caller-supplied region list against an image length.

use core::fmt;

use crate::{Error, Region};

/// Default value of [`ValidationPolicy::max_regions`].
pub const DEFAULT_MAX_REGIONS: usize = 256;

/// Which checks [`validate_regions`] performs.
///
/// Out-of-bounds regions are always reported. Construct with
/// [`ValidationPolicy::strict`] or [`ValidationPolicy::bounds_only`] and
/// adjust the public fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ValidationPolicy {
    /// Report [`Finding::Unsorted`] when a region starts before its predecessor.
    pub require_sorted: bool,
    /// Do not report [`Finding::Overlap`].
    pub allow_overlap: bool,
    /// Do not report [`Finding::Empty`].
    pub allow_empty: bool,
    /// Report [`Finding::Misaligned`] for regions violating their alignment.
    pub check_alignment: bool,
    /// Report [`Finding::Gap`] for bytes of `[0, image_len)` covered by no
    /// non-empty region.
    pub report_gaps: bool,
    /// Maximum accepted number of regions. Overlap and gap detection are
    /// O(n²), so this bounds the work. Larger inputs fail with
    /// [`Error::TooManyRegions`].
    pub max_regions: usize,
}

impl ValidationPolicy {
    /// Every check enabled; `max_regions` = [`DEFAULT_MAX_REGIONS`].
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            require_sorted: true,
            allow_overlap: false,
            allow_empty: false,
            check_alignment: true,
            report_gaps: true,
            max_regions: DEFAULT_MAX_REGIONS,
        }
    }

    /// Only out-of-bounds checks; `max_regions` = [`DEFAULT_MAX_REGIONS`].
    #[must_use]
    pub const fn bounds_only() -> Self {
        Self {
            require_sorted: false,
            allow_overlap: true,
            allow_empty: true,
            check_alignment: false,
            report_gaps: false,
            max_regions: DEFAULT_MAX_REGIONS,
        }
    }
}

impl Default for ValidationPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

/// A problem found by [`validate_regions`]. Indices refer to the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The region ends beyond the image.
    OutOfBounds {
        /// Region index.
        index: usize,
        /// Region end offset (exclusive).
        end: u64,
        /// Image length supplied by the caller.
        image_len: u64,
    },
    /// The region's start offset violates its alignment requirement.
    Misaligned {
        /// Region index.
        index: usize,
        /// Region start offset.
        offset: u64,
        /// Required alignment.
        alignment: u32,
    },
    /// The region has zero length.
    Empty {
        /// Region index.
        index: usize,
    },
    /// The region starts before the previous region (order is by offset).
    Unsorted {
        /// Region index (always >= 1).
        index: usize,
    },
    /// Two regions share bytes.
    Overlap {
        /// Lower index of the pair.
        first: usize,
        /// Higher index of the pair.
        second: usize,
        /// Start of the shared range.
        offset: u64,
        /// Length of the shared range (>= 1).
        len: u64,
    },
    /// Bytes of the image not covered by any non-empty region.
    Gap {
        /// Start of the hole.
        offset: u64,
        /// Length of the hole (>= 1).
        len: u64,
    },
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OutOfBounds {
                index,
                end,
                image_len,
            } => write!(
                f,
                "region {index} ends at {end:#x}, beyond image length {image_len:#x}"
            ),
            Self::Misaligned {
                index,
                offset,
                alignment,
            } => write!(
                f,
                "region {index} offset {offset:#x} is not a multiple of {alignment:#x}"
            ),
            Self::Empty { index } => write!(f, "region {index} is empty"),
            Self::Unsorted { index } => {
                write!(f, "region {index} starts before the previous region")
            }
            Self::Overlap {
                first,
                second,
                offset,
                len,
            } => write!(
                f,
                "regions {first} and {second} overlap in {len:#x} bytes at {offset:#x}"
            ),
            Self::Gap { offset, len } => {
                write!(f, "gap of {len:#x} bytes at {offset:#x}")
            }
        }
    }
}

/// Counters returned by [`validate_regions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ValidationSummary {
    /// Findings written to the output slice.
    pub written: usize,
    /// Findings detected (saturating), including those that did not fit.
    pub total: usize,
}

impl ValidationSummary {
    /// Returns `true` if some findings did not fit in the output slice.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.total > self.written
    }

    /// Returns `true` if no finding was detected.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.total == 0
    }
}

struct Sink<'a> {
    out: &'a mut [Finding],
    written: usize,
    total: usize,
}

impl Sink<'_> {
    fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.out.get_mut(self.written) {
            *slot = finding;
            self.written += 1;
        }
        self.total = self.total.saturating_add(1);
    }
}

/// Validates `regions` against an image of `image_len` bytes.
///
/// Findings are written to `out` in this order: per-region checks in index
/// order (out-of-bounds, misaligned, empty, unsorted), then overlapping pairs
/// `(i, j)` with `i < j` in lexicographic order, then gaps by ascending
/// offset. When `out` is full, further findings are counted in
/// [`ValidationSummary::total`] but not stored.
///
/// The region list does not need to be sorted for overlap or gap detection.
/// Work is O(n²) in the number of regions, bounded by
/// [`ValidationPolicy::max_regions`]. No allocation, no recursion.
///
/// # Errors
///
/// [`Error::TooManyRegions`] if `regions.len() > policy.max_regions`.
pub fn validate_regions(
    regions: &[Region],
    image_len: u64,
    policy: &ValidationPolicy,
    out: &mut [Finding],
) -> Result<ValidationSummary, Error> {
    if regions.len() > policy.max_regions {
        return Err(Error::TooManyRegions);
    }
    let mut sink = Sink {
        out,
        written: 0,
        total: 0,
    };

    let mut prev_offset: Option<u64> = None;
    for (index, region) in regions.iter().enumerate() {
        if !region.fits_in(image_len) {
            sink.push(Finding::OutOfBounds {
                index,
                end: region.end(),
                image_len,
            });
        }
        if policy.check_alignment && !region.is_aligned() {
            sink.push(Finding::Misaligned {
                index,
                offset: region.offset(),
                alignment: region.alignment(),
            });
        }
        if !policy.allow_empty && region.is_empty() {
            sink.push(Finding::Empty { index });
        }
        if policy.require_sorted {
            if let Some(prev) = prev_offset {
                if region.offset() < prev {
                    sink.push(Finding::Unsorted { index });
                }
            }
        }
        prev_offset = Some(region.offset());
    }

    if !policy.allow_overlap {
        for (first, a) in regions.iter().enumerate() {
            for (second, b) in regions.iter().enumerate().skip(first + 1) {
                if let Some(shared) = a.intersection(b) {
                    sink.push(Finding::Overlap {
                        first,
                        second,
                        offset: shared.offset(),
                        len: shared.len(),
                    });
                }
            }
        }
    }

    if policy.report_gaps {
        report_gaps(regions, image_len, &mut sink);
    }

    Ok(ValidationSummary {
        written: sink.written,
        total: sink.total,
    })
}

/// Sweeps `[0, image_len)` and reports holes without sorting.
///
/// Each iteration either moves `cursor` to the furthest end of the regions
/// covering it (strictly increasing, and always some region's end, so at most
/// `n` such steps) or emits a gap and moves `cursor` to the next region start
/// or to `image_len` (at most one more than the number of cover steps). So
/// `2n + 2` iterations always suffice; the explicit bound is defensive.
fn report_gaps(regions: &[Region], image_len: u64, sink: &mut Sink<'_>) {
    let max_iterations = regions.len().saturating_mul(2).saturating_add(2);
    let mut cursor: u64 = 0;
    let mut iterations = 0usize;
    while cursor < image_len && iterations < max_iterations {
        iterations += 1;
        let mut cover_end: Option<u64> = None;
        let mut next_start: Option<u64> = None;
        for region in regions {
            if region.is_empty() {
                continue;
            }
            if region.contains_offset(cursor) {
                let end = region.end();
                cover_end = Some(match cover_end {
                    Some(e) if e >= end => e,
                    _ => end,
                });
            } else if region.offset() > cursor {
                let start = region.offset();
                next_start = Some(match next_start {
                    Some(s) if s <= start => s,
                    _ => start,
                });
            }
        }
        if let Some(end) = cover_end {
            cursor = if end < image_len { end } else { image_len };
        } else {
            let gap_end = match next_start {
                Some(s) if s < image_len => s,
                _ => image_len,
            };
            // gap_end > cursor: next_start > cursor and image_len > cursor.
            sink.push(Finding::Gap {
                offset: cursor,
                len: gap_end.saturating_sub(cursor),
            });
            cursor = gap_end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RegionKind;
    use std::string::ToString;

    fn r(offset: u64, len: u64) -> Region {
        Region::new(offset, len, RegionKind::Data).unwrap()
    }

    fn run(regions: &[Region], image_len: u64, policy: &ValidationPolicy) -> std::vec::Vec<Finding> {
        let mut out = [Finding::Empty { index: 0 }; 32];
        let s = validate_regions(regions, image_len, policy, &mut out).unwrap();
        assert!(!s.truncated());
        out[..s.written].to_vec()
    }

    #[test]
    fn clean_layout_has_no_findings() {
        let regions = [r(0, 0x20), r(0x20, 0x7E0), r(0x800, 0x800)];
        let mut out = [Finding::Empty { index: 0 }; 4];
        let s = validate_regions(&regions, 0x1000, &ValidationPolicy::strict(), &mut out).unwrap();
        assert!(s.is_clean());
        assert_eq!(s.written, 0);
    }

    #[test]
    fn out_of_bounds_and_gap() {
        let regions = [r(0, 0x20), r(0x20, 0x7E0), r(0x900, 0x800)];
        let f = run(&regions, 0x1000, &ValidationPolicy::strict());
        assert_eq!(
            f,
            [
                Finding::OutOfBounds {
                    index: 2,
                    end: 0x1100,
                    image_len: 0x1000
                },
                Finding::Gap {
                    offset: 0x800,
                    len: 0x100
                },
            ]
        );
    }

    #[test]
    fn overlap_pairs_reported_with_intersection() {
        let regions = [r(0, 10), r(5, 10), r(8, 1)];
        let f = run(&regions, 15, &ValidationPolicy::strict());
        assert_eq!(
            f,
            [
                Finding::Overlap { first: 0, second: 1, offset: 5, len: 5 },
                Finding::Overlap { first: 0, second: 2, offset: 8, len: 1 },
                Finding::Overlap { first: 1, second: 2, offset: 8, len: 1 },
            ]
        );
        assert!(run(&regions, 15, &ValidationPolicy::bounds_only()).is_empty());
    }

    #[test]
    fn unsorted_misaligned_empty() {
        let regions = [
            r(0x100, 0x10),
            r(0x0, 0x10).with_alignment(0x10).unwrap(),
            r(0x13, 0x1).with_alignment(4).unwrap(),
            r(0x50, 0),
        ];
        let mut p = ValidationPolicy::strict();
        p.report_gaps = false;
        let f = run(&regions, 0x200, &p);
        assert_eq!(
            f,
            [
                Finding::Unsorted { index: 1 },
                Finding::Misaligned { index: 2, offset: 0x13, alignment: 4 },
                Finding::Empty { index: 3 },
            ]
        );
    }

    #[test]
    fn gaps_for_unsorted_overlapping_input() {
        // Coverage: [2,5) [4,8) [12,14) in shuffled order, image 16.
        let regions = [r(12, 2), r(4, 4), r(2, 3)];
        let mut p = ValidationPolicy::bounds_only();
        p.report_gaps = true;
        let f = run(&regions, 16, &p);
        assert_eq!(
            f,
            [
                Finding::Gap { offset: 0, len: 2 },
                Finding::Gap { offset: 8, len: 4 },
                Finding::Gap { offset: 14, len: 2 },
            ]
        );
    }

    #[test]
    fn gaps_ignore_empty_and_clamp_to_image() {
        let regions = [r(3, 0), r(5, 100)];
        let mut p = ValidationPolicy::bounds_only();
        p.report_gaps = true;
        let f = run(&regions, 10, &p);
        assert_eq!(
            f,
            [
                Finding::OutOfBounds { index: 1, end: 105, image_len: 10 },
                Finding::Gap { offset: 0, len: 5 },
            ]
        );
    }

    #[test]
    fn empty_list_is_one_gap_or_clean() {
        let mut p = ValidationPolicy::strict();
        assert_eq!(run(&[], 7, &p), [Finding::Gap { offset: 0, len: 7 }]);
        assert!(run(&[], 0, &p).is_empty());
        p.report_gaps = false;
        assert!(run(&[], 7, &p).is_empty());
    }

    #[test]
    fn u64_edges() {
        let regions = [
            Region::new(u64::MAX - 1, 1, RegionKind::Data).unwrap(),
            Region::new(0, u64::MAX - 1, RegionKind::Data).unwrap(),
        ];
        // [MAX-1, MAX) and [0, MAX-1) are adjacent and cover [0, MAX) exactly.
        let f = run(&regions, u64::MAX, &ValidationPolicy::strict());
        assert_eq!(f, [Finding::Unsorted { index: 1 }]);
        // One byte shorter image: region 0 now ends past the image.
        let f = run(&regions, u64::MAX - 1, &ValidationPolicy::strict());
        assert_eq!(
            f,
            [
                Finding::OutOfBounds {
                    index: 0,
                    end: u64::MAX,
                    image_len: u64::MAX - 1
                },
                Finding::Unsorted { index: 1 },
            ]
        );
        // A huge gap is reported with its exact length.
        let tail = [Region::new(u64::MAX - 1, 1, RegionKind::Data).unwrap()];
        let f = run(&tail, u64::MAX, &ValidationPolicy::strict());
        assert_eq!(f, [Finding::Gap { offset: 0, len: u64::MAX - 1 }]);
    }

    #[test]
    fn truncation_counts_total() {
        let regions = [r(0, 4), r(1, 4), r(2, 4), r(3, 4)];
        let mut out = [Finding::Empty { index: 0 }; 2];
        let s = validate_regions(&regions, 7, &ValidationPolicy::strict(), &mut out).unwrap();
        // 6 overlapping pairs among 4 mutually overlapping regions.
        assert_eq!(s.written, 2);
        assert_eq!(s.total, 6);
        assert!(s.truncated());
        let mut none: [Finding; 0] = [];
        let s = validate_regions(&regions, 7, &ValidationPolicy::strict(), &mut none).unwrap();
        assert_eq!((s.written, s.total), (0, 6));
    }

    #[test]
    fn too_many_regions() {
        let mut p = ValidationPolicy::strict();
        p.max_regions = 1;
        let regions = [r(0, 1), r(1, 1)];
        assert_eq!(
            validate_regions(&regions, 2, &p, &mut []),
            Err(Error::TooManyRegions)
        );
        p.max_regions = 2;
        assert!(validate_regions(&regions, 2, &p, &mut []).is_ok());
    }

    #[test]
    fn finding_display() {
        let s = Finding::Gap { offset: 0x10, len: 0x2 }.to_string();
        assert_eq!(s, "gap of 0x2 bytes at 0x10");
    }
}
