//! Typed findings and a bounded collector.

use core::fmt;

use crate::entry::LabelError;

/// Ordered severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Unusual but unlikely to matter.
    Low,
    /// Likely misconfiguration.
    Medium,
    /// ESP-IDF tooling or bootloader would reject it, or data integrity is at risk.
    High,
}

/// A configuration observation about a partition table. Slots are 32-byte slot indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// Two partitions occupy overlapping flash ranges.
    Overlap {
        /// Lower slot.
        first: u8,
        /// Higher slot.
        second: u8,
    },
    /// Offset not aligned (app: 64 KiB, others: 4 KiB).
    OffsetMisaligned {
        /// Slot.
        slot: u8,
        /// Offset.
        offset: u32,
        /// Required alignment.
        required: u32,
    },
    /// App partition size not a multiple of 4 KiB.
    AppSizeMisaligned {
        /// Slot.
        slot: u8,
        /// Size.
        size: u32,
    },
    /// Partition has size zero.
    ZeroSize {
        /// Slot.
        slot: u8,
    },
    /// Partition ends beyond the policy flash size.
    ExceedsFlash {
        /// Slot.
        slot: u8,
        /// One past the last byte.
        end: u64,
        /// Policy flash size.
        flash_size: u32,
    },
    /// Partition starts inside the bootloader / partition-table region.
    OverlapsReservedRegion {
        /// Slot.
        slot: u8,
        /// Offset.
        offset: u32,
        /// End of the reserved region (`table_offset + 0x1000`).
        reserved_end: u64,
    },
    /// Two partitions share a label.
    DuplicateLabel {
        /// Lower slot.
        first: u8,
        /// Higher slot.
        second: u8,
    },
    /// Label is empty, non-printable or has non-zero padding.
    LabelInvalid {
        /// Slot.
        slot: u8,
        /// Reason.
        error: LabelError,
    },
    /// Label uses all 16 bytes without a NUL (legal, but fragile for C consumers).
    LabelNotNulTerminated {
        /// Slot.
        slot: u8,
    },
    /// An `ota_N` app exists but there is no `data/ota` (otadata) partition.
    OtaAppWithoutOtadata {
        /// First OTA app slot.
        slot: u8,
    },
    /// More than one otadata partition.
    MultipleOtadata {
        /// First otadata slot.
        first: u8,
        /// Another otadata slot.
        second: u8,
    },
    /// Otadata size is not 0x2000.
    OtadataSizeUnexpected {
        /// Slot.
        slot: u8,
        /// Size found.
        size: u32,
    },
    /// More than one factory app.
    MultipleFactory {
        /// First factory slot.
        first: u8,
        /// Another factory slot.
        second: u8,
    },
    /// Two app partitions use the same `ota_N` subtype.
    DuplicateOtaSlot {
        /// First slot.
        first: u8,
        /// Another slot.
        second: u8,
        /// OTA slot number N.
        ota: u8,
    },
    /// No app partition at all.
    NoBootableApp,
    /// `nvs_keys` partition without the encrypted flag. Advisory: ESP-IDF encrypts it
    /// whenever flash encryption is enabled, regardless of the flag.
    NvsKeysNotFlaggedEncrypted {
        /// Slot.
        slot: u8,
    },
    /// Read-only flag on a partition that must stay writable (data/ota, data/coredump)
    /// or that ESP-IDF supports only for data partitions.
    ReadOnlyNotAllowed {
        /// Slot.
        slot: u8,
    },
    /// Flag bits other than encrypted (bit 0) and readonly (bit 1).
    UnknownFlags {
        /// Slot.
        slot: u8,
        /// Unknown bits.
        bits: u32,
    },
    /// Reserved/unassigned type (0x04..=0x3F or 0xFF).
    UnknownType {
        /// Slot.
        slot: u8,
        /// Raw type.
        raw: u8,
    },
    /// Unassigned subtype of a known type.
    UnknownSubtype {
        /// Slot.
        slot: u8,
        /// Raw subtype.
        raw: u8,
    },
    /// MD5 record does not match the preceding slots.
    Md5Mismatch,
    /// Policy requires an MD5 record but none exists.
    Md5Missing,
    /// MD5 record present but not compared.
    Md5NotChecked,
    /// Bytes 2..16 of the MD5 record are not all `0xFF`.
    Md5PaddingInvalid,
    /// Entries placed after the MD5 record are not covered by it.
    EntriesAfterMd5 {
        /// Number of uncovered entries.
        count: u8,
    },
}

impl Finding {
    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::LabelNotNulTerminated { .. }
            | Self::NvsKeysNotFlaggedEncrypted { .. }
            | Self::UnknownType { .. }
            | Self::UnknownSubtype { .. }
            | Self::Md5NotChecked => Severity::Info,
            Self::UnknownFlags { .. } | Self::Md5PaddingInvalid => Severity::Low,
            Self::ZeroSize { .. }
            | Self::AppSizeMisaligned { .. }
            | Self::DuplicateLabel { .. }
            | Self::LabelInvalid { .. }
            | Self::OtadataSizeUnexpected { .. }
            | Self::MultipleFactory { .. }
            | Self::DuplicateOtaSlot { .. }
            | Self::NoBootableApp
            | Self::Md5Missing
            | Self::EntriesAfterMd5 { .. }
            | Self::ReadOnlyNotAllowed { .. } => Severity::Medium,
            Self::Overlap { .. }
            | Self::OffsetMisaligned { .. }
            | Self::ExceedsFlash { .. }
            | Self::OverlapsReservedRegion { .. }
            | Self::OtaAppWithoutOtadata { .. }
            | Self::MultipleOtadata { .. }
            | Self::Md5Mismatch => Severity::High,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overlap { first, second } => {
                write!(f, "partitions in slots {first} and {second} overlap")
            }
            Self::OffsetMisaligned { slot, offset, required } => write!(
                f,
                "slot {slot}: offset 0x{offset:x} not aligned to 0x{required:x}"
            ),
            Self::AppSizeMisaligned { slot, size } => {
                write!(f, "slot {slot}: app size 0x{size:x} not aligned to 0x1000")
            }
            Self::ZeroSize { slot } => write!(f, "slot {slot}: zero size"),
            Self::ExceedsFlash { slot, end, flash_size } => write!(
                f,
                "slot {slot}: ends at 0x{end:x}, beyond flash size 0x{flash_size:x}"
            ),
            Self::OverlapsReservedRegion { slot, offset, reserved_end } => write!(
                f,
                "slot {slot}: offset 0x{offset:x} below end of reserved region 0x{reserved_end:x}"
            ),
            Self::DuplicateLabel { first, second } => {
                write!(f, "slots {first} and {second} share a label")
            }
            Self::LabelInvalid { slot, error } => write!(f, "slot {slot}: {error}"),
            Self::LabelNotNulTerminated { slot } => {
                write!(f, "slot {slot}: label fills 16 bytes without nul")
            }
            Self::OtaAppWithoutOtadata { slot } => {
                write!(f, "slot {slot}: ota app without otadata partition")
            }
            Self::MultipleOtadata { first, second } => {
                write!(f, "slots {first} and {second} are both otadata")
            }
            Self::OtadataSizeUnexpected { slot, size } => {
                write!(f, "slot {slot}: otadata size 0x{size:x}, expected 0x2000")
            }
            Self::MultipleFactory { first, second } => {
                write!(f, "slots {first} and {second} are both factory apps")
            }
            Self::DuplicateOtaSlot { first, second, ota } => {
                write!(f, "slots {first} and {second} are both ota_{ota}")
            }
            Self::NoBootableApp => f.write_str("no app partition"),
            Self::NvsKeysNotFlaggedEncrypted { slot } => write!(
                f,
                "slot {slot}: nvs_keys without encrypted flag (encrypted anyway when flash \
                 encryption is enabled)"
            ),
            Self::ReadOnlyNotAllowed { slot } => {
                write!(f, "slot {slot}: readonly flag not allowed for this partition")
            }
            Self::UnknownFlags { slot, bits } => {
                write!(f, "slot {slot}: unknown flag bits 0x{bits:08x}")
            }
            Self::UnknownType { slot, raw } => write!(f, "slot {slot}: unknown type 0x{raw:02x}"),
            Self::UnknownSubtype { slot, raw } => {
                write!(f, "slot {slot}: unknown subtype 0x{raw:02x}")
            }
            Self::Md5Mismatch => f.write_str("md5 checksum mismatch"),
            Self::Md5Missing => f.write_str("md5 checksum record missing"),
            Self::Md5NotChecked => f.write_str("md5 checksum not checked"),
            Self::Md5PaddingInvalid => f.write_str("md5 record padding is not 0xff"),
            Self::EntriesAfterMd5 { count } => {
                write!(f, "{count} entries after the md5 record are not covered")
            }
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
    fn bounded_collection() {
        let mut l = FindingList::<2>::new();
        assert!(l.push(Finding::NoBootableApp));
        assert!(l.push(Finding::Md5Mismatch));
        assert!(!l.push(Finding::Md5Missing));
        assert_eq!((l.len(), l.dropped()), (2, 1));
        assert_eq!(l.highest_severity(), Some(Severity::High));
    }

    #[test]
    fn display_is_lowercase_text() {
        let s = std::format!("{}", Finding::ZeroSize { slot: 3 });
        assert_eq!(s, "slot 3: zero size");
    }
}
