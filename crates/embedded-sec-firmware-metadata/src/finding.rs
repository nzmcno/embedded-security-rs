//! Typed findings and a bounded collector.

use core::fmt;

use crate::app_desc::{TextError, TextFieldId};
use crate::header::ChipId;

/// Ordered severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Unusual but unlikely to matter.
    Low,
    /// Likely misconfiguration or policy deviation.
    Medium,
    /// The ESP-IDF bootloader would reject the image, or integrity/policy is violated.
    High,
}

/// A semantic observation about a parsed image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The chip id is not assigned in the consulted ESP-IDF header (or is `0xFFFF`).
    UnknownChipId {
        /// Raw chip id.
        raw: u16,
    },
    /// The chip id differs from the policy's expected chip.
    ChipIdMismatch {
        /// Chip required by policy.
        expected: ChipId,
        /// Chip declared by the image.
        found: ChipId,
    },
    /// Minimum chip revision is greater than maximum chip revision.
    ChipRevisionRangeInverted {
        /// `min_chip_rev_full`.
        min_full: u16,
        /// `max_chip_rev_full`.
        max_full: u16,
    },
    /// The `hash_appended` byte is neither 0 nor 1 (treated as "present").
    HashAppendedFlagNonCanonical {
        /// Raw byte.
        value: u8,
    },
    /// The image declares no segments.
    NoSegments,
    /// Segment length is not a multiple of 4 (the ESP-IDF loader rejects this).
    SegmentLengthUnaligned {
        /// Segment index.
        index: u8,
        /// Declared data length.
        data_len: u32,
    },
    /// A loaded segment is not fully inside any policy load region.
    SegmentOutsideLoadRegions {
        /// Segment index.
        index: u8,
        /// Load address.
        load_addr: u32,
        /// Data length.
        data_len: u32,
    },
    /// Two loaded segments occupy overlapping address ranges.
    SegmentOverlap {
        /// Lower segment index.
        first: u8,
        /// Higher segment index.
        second: u8,
    },
    /// A flash-mapped segment's data offset and load address differ modulo the MMU page.
    MappedSegmentMisaligned {
        /// Segment index.
        index: u8,
        /// Data offset within the image.
        data_offset: u32,
        /// Load address.
        load_addr: u32,
    },
    /// No application descriptor at the start of the first segment.
    AppDescMissing,
    /// The descriptor magic is present but the first segment is shorter than 256 bytes.
    AppDescTruncated,
    /// A descriptor text field is not NUL-terminated printable ASCII.
    AppDescTextInvalid {
        /// Which field.
        field: TextFieldId,
        /// Why.
        error: TextError,
    },
    /// `secure_version` is below the policy minimum (anti-rollback).
    SecureVersionBelowPolicy {
        /// Value in the image.
        found: u32,
        /// Policy minimum.
        minimum: u32,
    },
    /// Stored checksum byte differs from the recomputed one.
    ChecksumMismatch {
        /// Stored byte.
        stored: u8,
        /// Recomputed byte.
        computed: u8,
    },
    /// Policy requires an appended SHA-256 but the header does not announce one.
    AppendedHashMissing,
    /// Appended SHA-256 does not match the image contents.
    AppendedHashMismatch,
    /// An appended SHA-256 exists but was not compared.
    AppendedHashNotChecked,
}

impl Finding {
    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::AppendedHashNotChecked => Severity::Info,
            Self::HashAppendedFlagNonCanonical { .. }
            | Self::ChipRevisionRangeInverted { .. }
            | Self::AppDescTextInvalid { .. } => Severity::Low,
            Self::UnknownChipId { .. }
            | Self::NoSegments
            | Self::AppDescMissing
            | Self::AppDescTruncated
            | Self::AppendedHashMissing => Severity::Medium,
            Self::ChipIdMismatch { .. }
            | Self::SegmentLengthUnaligned { .. }
            | Self::SegmentOutsideLoadRegions { .. }
            | Self::SegmentOverlap { .. }
            | Self::MappedSegmentMisaligned { .. }
            | Self::SecureVersionBelowPolicy { .. }
            | Self::ChecksumMismatch { .. }
            | Self::AppendedHashMismatch => Severity::High,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownChipId { raw } => write!(f, "unknown chip id 0x{raw:04x}"),
            Self::ChipIdMismatch { expected, found } => {
                write!(f, "chip id {found:?} does not match expected {expected:?}")
            }
            Self::ChipRevisionRangeInverted { min_full, max_full } => {
                write!(f, "min chip revision {min_full} exceeds max {max_full}")
            }
            Self::HashAppendedFlagNonCanonical { value } => {
                write!(f, "hash_appended byte 0x{value:02x} is not 0 or 1")
            }
            Self::NoSegments => f.write_str("image declares no segments"),
            Self::SegmentLengthUnaligned { index, data_len } => {
                write!(f, "segment {index} length {data_len} is not a multiple of 4")
            }
            Self::SegmentOutsideLoadRegions { index, load_addr, data_len } => write!(
                f,
                "segment {index} at 0x{load_addr:08x} (+{data_len}) is outside allowed regions"
            ),
            Self::SegmentOverlap { first, second } => {
                write!(f, "segments {first} and {second} overlap")
            }
            Self::MappedSegmentMisaligned { index, data_offset, load_addr } => write!(
                f,
                "mapped segment {index}: data offset 0x{data_offset:x} and load address \
                 0x{load_addr:08x} differ modulo the mmu page"
            ),
            Self::AppDescMissing => f.write_str("application descriptor missing"),
            Self::AppDescTruncated => f.write_str("application descriptor truncated"),
            Self::AppDescTextInvalid { field, error } => {
                write!(f, "application descriptor field {field}: {error}")
            }
            Self::SecureVersionBelowPolicy { found, minimum } => {
                write!(f, "secure_version {found} below policy minimum {minimum}")
            }
            Self::ChecksumMismatch { stored, computed } => write!(
                f,
                "checksum mismatch: stored 0x{stored:02x}, computed 0x{computed:02x}"
            ),
            Self::AppendedHashMissing => f.write_str("appended sha-256 required but absent"),
            Self::AppendedHashMismatch => f.write_str("appended sha-256 mismatch"),
            Self::AppendedHashNotChecked => f.write_str("appended sha-256 not checked"),
        }
    }
}

/// Fixed-capacity finding collector. Findings beyond `N` are counted, not stored.
#[derive(Debug, Clone)]
pub struct FindingList<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
}

impl<const N: usize> FindingList<N> {
    /// Creates an empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Stores `finding`; returns `false` (and counts it as dropped) when full.
    pub fn push(&mut self, finding: Finding) -> bool {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }

    /// Stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Highest stored severity.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl<const N: usize> Default for FindingList<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_exhaustion_counts_drops() {
        let mut l = FindingList::<1>::new();
        assert!(l.is_empty());
        assert!(l.push(Finding::NoSegments));
        assert!(!l.push(Finding::AppDescMissing));
        assert_eq!(l.len(), 1);
        assert_eq!(l.dropped(), 1);
        assert_eq!(l.iter().next(), Some(&Finding::NoSegments));
        assert_eq!(l.highest_severity(), Some(Severity::Medium));
    }

    #[test]
    fn zero_capacity() {
        let mut l = FindingList::<0>::new();
        assert!(!l.push(Finding::NoSegments));
        assert_eq!(l.dropped(), 1);
        assert_eq!(l.highest_severity(), None);
    }

    #[test]
    fn severity_order_and_display() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Low > Severity::Info);
        let s = std::format!("{}", Finding::ChecksumMismatch { stored: 1, computed: 2 });
        assert_eq!(s, "checksum mismatch: stored 0x01, computed 0x02");
    }
}
