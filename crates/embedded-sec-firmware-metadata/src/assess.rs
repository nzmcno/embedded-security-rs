//! Policy evaluation of a parsed image.

use crate::app_desc::AppDescError;
use crate::finding::Finding;
use crate::header::ChipId;
use crate::image::{HashStatus, ImageInfo};
use crate::region::{LoadRegion, RegionKind, ESP32S3_LOAD_REGIONS, MMU_PAGE_SIZE};

/// Caller policy for [`assess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImagePolicy<'r> {
    /// Chip the image must target; `None` skips the check.
    pub expected_chip: Option<ChipId>,
    /// Minimum acceptable `secure_version`; `None` skips the check.
    pub min_secure_version: Option<u32>,
    /// Report [`Finding::AppDescMissing`] when no descriptor is present.
    pub require_app_desc: bool,
    /// Report [`Finding::AppendedHashMissing`] when no simple hash is appended.
    pub require_appended_hash: bool,
    /// Allowed load regions; empty disables region and mapping checks.
    pub load_regions: &'r [LoadRegion],
}

impl<'r> ImagePolicy<'r> {
    /// Permissive policy: no chip, no minimum version, descriptor required, no regions.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            expected_chip: None,
            min_secure_version: None,
            require_app_desc: true,
            require_appended_hash: false,
            load_regions: &[],
        }
    }

    /// Sets the expected chip.
    #[must_use]
    pub const fn with_expected_chip(mut self, chip: ChipId) -> Self {
        self.expected_chip = Some(chip);
        self
    }

    /// Sets the minimum `secure_version`.
    #[must_use]
    pub const fn with_min_secure_version(mut self, min: u32) -> Self {
        self.min_secure_version = Some(min);
        self
    }

    /// Sets whether an appended hash is required.
    #[must_use]
    pub const fn with_required_appended_hash(mut self, required: bool) -> Self {
        self.require_appended_hash = required;
        self
    }

    /// Sets whether an application descriptor is required.
    #[must_use]
    pub const fn with_required_app_desc(mut self, required: bool) -> Self {
        self.require_app_desc = required;
        self
    }

    /// Sets the allowed load regions.
    #[must_use]
    pub const fn with_load_regions(mut self, regions: &'r [LoadRegion]) -> Self {
        self.load_regions = regions;
        self
    }
}

impl ImagePolicy<'static> {
    /// Policy for ESP32-S3 application images: expects [`ChipId::Esp32S3`] and checks
    /// segments against [`ESP32S3_LOAD_REGIONS`].
    #[must_use]
    pub const fn esp32s3() -> Self {
        Self {
            expected_chip: Some(ChipId::Esp32S3),
            min_secure_version: None,
            require_app_desc: true,
            require_appended_hash: false,
            load_regions: ESP32S3_LOAD_REGIONS,
        }
    }
}

impl Default for ImagePolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

struct Emitter<F: FnMut(Finding)> {
    sink: F,
    count: usize,
}

impl<F: FnMut(Finding)> Emitter<F> {
    fn emit(&mut self, finding: Finding) {
        self.count = self.count.saturating_add(1);
        (self.sink)(finding);
    }
}

/// Evaluates `image` against `policy` and passes every finding to `sink`.
///
/// `hash` is the result of `ImageInfo::verify_appended_hash` (feature `sha2`),
/// [`ImageInfo::check_appended_hash_with`], or [`ImageInfo::unchecked_hash_status`].
/// Returns the number of findings emitted. Work is bounded: at most 16 segments and
/// 120 segment pairs.
pub fn assess<F: FnMut(Finding)>(
    image: &ImageInfo<'_>,
    policy: &ImagePolicy<'_>,
    hash: HashStatus,
    sink: F,
) -> usize {
    let mut out = Emitter { sink, count: 0 };
    check_header(image, policy, &mut out);
    check_segments(image, policy, &mut out);
    check_app_desc(image, policy, &mut out);
    check_integrity(image, policy, hash, &mut out);
    out.count
}

fn check_header<F: FnMut(Finding)>(
    image: &ImageInfo<'_>,
    policy: &ImagePolicy<'_>,
    out: &mut Emitter<F>,
) {
    let h = image.header();
    if !h.chip_id.is_known() {
        out.emit(Finding::UnknownChipId { raw: h.chip_id.to_raw() });
    }
    if let Some(expected) = policy.expected_chip {
        if expected != h.chip_id {
            out.emit(Finding::ChipIdMismatch { expected, found: h.chip_id });
        }
    }
    if h.min_chip_rev_full > h.max_chip_rev_full {
        out.emit(Finding::ChipRevisionRangeInverted {
            min_full: h.min_chip_rev_full,
            max_full: h.max_chip_rev_full,
        });
    }
    if h.hash_appended > 1 {
        out.emit(Finding::HashAppendedFlagNonCanonical { value: h.hash_appended });
    }
}

fn check_segments<F: FnMut(Finding)>(
    image: &ImageInfo<'_>,
    policy: &ImagePolicy<'_>,
    out: &mut Emitter<F>,
) {
    let segments = image.segments();
    if segments.is_empty() {
        out.emit(Finding::NoSegments);
    }
    for seg in segments {
        if seg.data_len % 4 != 0 {
            out.emit(Finding::SegmentLengthUnaligned { index: seg.index, data_len: seg.data_len });
        }
        if !seg.is_loaded() || policy.load_regions.is_empty() {
            continue;
        }
        match policy
            .load_regions
            .iter()
            .find(|r| r.contains_range(seg.load_addr, seg.data_len))
        {
            None => out.emit(Finding::SegmentOutsideLoadRegions {
                index: seg.index,
                load_addr: seg.load_addr,
                data_len: seg.data_len,
            }),
            Some(region) => {
                if region.kind == RegionKind::FlashMapped
                    && seg.data_offset % MMU_PAGE_SIZE != seg.load_addr % MMU_PAGE_SIZE
                {
                    out.emit(Finding::MappedSegmentMisaligned {
                        index: seg.index,
                        data_offset: seg.data_offset,
                        load_addr: seg.load_addr,
                    });
                }
            }
        }
    }
    for (i, a) in segments.iter().enumerate() {
        for b in segments.iter().skip(i.saturating_add(1)) {
            if a.overlaps(b) {
                out.emit(Finding::SegmentOverlap { first: a.index, second: b.index });
            }
        }
    }
}

fn check_app_desc<F: FnMut(Finding)>(
    image: &ImageInfo<'_>,
    policy: &ImagePolicy<'_>,
    out: &mut Emitter<F>,
) {
    match image.app_descriptor() {
        Ok(desc) => {
            if let Some(minimum) = policy.min_secure_version {
                if desc.secure_version < minimum {
                    out.emit(Finding::SecureVersionBelowPolicy {
                        found: desc.secure_version,
                        minimum,
                    });
                }
            }
            for (field, text) in desc.text_fields() {
                if let Err(error) = text.value() {
                    out.emit(Finding::AppDescTextInvalid { field, error });
                }
            }
        }
        Err(AppDescError::Truncated) => out.emit(Finding::AppDescTruncated),
        Err(_) => {
            if policy.require_app_desc || policy.min_secure_version.is_some() {
                out.emit(Finding::AppDescMissing);
            }
        }
    }
}

fn check_integrity<F: FnMut(Finding)>(
    image: &ImageInfo<'_>,
    policy: &ImagePolicy<'_>,
    hash: HashStatus,
    out: &mut Emitter<F>,
) {
    let c = image.checksum();
    if !c.is_valid() {
        out.emit(Finding::ChecksumMismatch { stored: c.stored, computed: c.computed });
    }
    match hash {
        HashStatus::NotAppended => {
            if policy.require_appended_hash {
                out.emit(Finding::AppendedHashMissing);
            }
        }
        HashStatus::NotChecked => out.emit(Finding::AppendedHashNotChecked),
        HashStatus::Mismatch => out.emit(Finding::AppendedHashMismatch),
        HashStatus::Match => {}
    }
}
