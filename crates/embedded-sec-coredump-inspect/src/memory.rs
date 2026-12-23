//! Kinds of memory and totals per kind.
//!
//! The map covers the ESP32-S3: ESP-IDF v6.1.1 `components/soc/esp32s3/include/soc/soc.h`,
//! lines 156-174. Addresses of other chips are reported as [`MemoryKind::Unknown`].

use crate::chip::ChipId;

/// The address overlap check is quadratic and runs only up to this many program headers.
pub const MAX_OVERLAP_SEGMENTS: usize = 256;

/// Memory a captured range belongs to.
///
/// An address cannot separate `.bss`, `.data`, heap and interrupt stack: all of them share
/// DRAM. Only the linker map or the ELF file of the application can.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MemoryKind {
    /// Internal data RAM: `.data`, `.bss`, heap, stacks.
    Dram,
    /// Internal instruction RAM.
    Iram,
    /// RTC fast memory, kept in deep sleep.
    RtcFast,
    /// RTC slow memory, kept in deep sleep.
    RtcSlow,
    /// Window for external RAM. Memory-mapped flash uses the same window.
    ExternalRam,
    /// Outside the known ranges, across a boundary, or no map for the chip.
    Unknown,
}

/// Start (inclusive) and end (exclusive) of each ESP32-S3 range.
const ESP32_S3_MAP: [(MemoryKind, u32, u32); 5] = [
    (MemoryKind::Dram, 0x3FC8_8000, 0x3FD0_0000),
    (MemoryKind::Iram, 0x4037_0000, 0x403E_0000),
    (MemoryKind::RtcFast, 0x600F_E000, 0x6010_0000),
    (MemoryKind::RtcSlow, 0x5000_0000, 0x5000_2000),
    (MemoryKind::ExternalRam, 0x3C00_0000, 0x3E00_0000),
];

impl MemoryKind {
    /// Every kind, in the order used for findings.
    pub const ALL: [Self; 6] = [
        Self::Dram,
        Self::Iram,
        Self::RtcFast,
        Self::RtcSlow,
        Self::ExternalRam,
        Self::Unknown,
    ];

    /// Classify a range. It must lie completely inside one kind of memory.
    #[must_use]
    pub fn classify(chip: Option<ChipId>, address: u32, size: u32) -> Self {
        if chip != Some(ChipId::Esp32S3) {
            return Self::Unknown;
        }
        let end = u64::from(address) + u64::from(size);
        ESP32_S3_MAP
            .iter()
            .find(|(_, low, high)| (*low..*high).contains(&address) && end <= u64::from(*high))
            .map_or(Self::Unknown, |(kind, _, _)| *kind)
    }

    /// Position in [`MemoryKind::ALL`].
    const fn index(self) -> usize {
        match self {
            Self::Dram => 0,
            Self::Iram => 1,
            Self::RtcFast => 2,
            Self::RtcSlow => 3,
            Self::ExternalRam => 4,
            Self::Unknown => 5,
        }
    }

    /// Lower-case name for messages.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Dram => "internal data RAM",
            Self::Iram => "internal instruction RAM",
            Self::RtcFast => "RTC fast memory",
            Self::RtcSlow => "RTC slow memory",
            Self::ExternalRam => "external RAM window",
            Self::Unknown => "unclassified memory",
        }
    }
}

/// Number and size of segments of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct RegionTotal {
    /// Number of non-empty segments.
    pub segments: u32,
    /// Bytes present in the supplied image.
    pub bytes: u64,
}

/// Totals over all `PT_LOAD` segments. Segments that overlap are counted each time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MemorySummary {
    /// Number of `PT_LOAD` segments.
    pub load_segments: u32,
    /// RAM bytes present in the supplied image, without placeholder stacks.
    pub captured_bytes: u64,
    /// Bytes that the segments claim but the supplied image does not contain.
    pub missing_bytes: u64,
    /// Part of `captured_bytes` in task control blocks.
    pub control_block_bytes: u64,
    /// Part of `captured_bytes` in task stacks.
    pub stack_bytes: u64,
    /// Constant frames that ESP-IDF wrote in place of damaged stacks. Not RAM.
    pub placeholder_bytes: u64,
    /// Pairs of segments with common addresses. `None` above [`MAX_OVERLAP_SEGMENTS`] headers.
    pub overlapping_pairs: Option<u32>,
    other: [RegionTotal; MemoryKind::ALL.len()],
}

impl MemorySummary {
    /// No segments.
    pub(crate) const EMPTY: Self = Self {
        load_segments: 0,
        captured_bytes: 0,
        missing_bytes: 0,
        control_block_bytes: 0,
        stack_bytes: 0,
        placeholder_bytes: 0,
        overlapping_pairs: None,
        other: [RegionTotal {
            segments: 0,
            bytes: 0,
        }; MemoryKind::ALL.len()],
    };

    /// Memory of one kind that is neither a control block nor recognisable as a task stack.
    #[must_use]
    pub fn other(&self, kind: MemoryKind) -> RegionTotal {
        self.other.get(kind.index()).copied().unwrap_or_default()
    }

    pub(crate) fn add_other(&mut self, kind: MemoryKind, bytes: u64) {
        if let Some(total) = self.other.get_mut(kind.index()) {
            total.segments = total.segments.saturating_add(1);
            total.bytes = total.bytes.saturating_add(bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S3: Option<ChipId> = Some(ChipId::Esp32S3);

    #[test]
    fn index_matches_all() {
        for (index, kind) in MemoryKind::ALL.iter().enumerate() {
            assert_eq!(kind.index(), index);
        }
    }

    #[test]
    fn range_boundaries() {
        for (kind, low, high) in ESP32_S3_MAP {
            assert_eq!(MemoryKind::classify(S3, low, high - low), kind);
            assert_eq!(MemoryKind::classify(S3, high - 4, 4), kind);
            assert_eq!(MemoryKind::classify(S3, high - 4, 8), MemoryKind::Unknown);
            assert_eq!(MemoryKind::classify(S3, low - 4, 4), MemoryKind::Unknown);
            assert_eq!(MemoryKind::classify(S3, high, 4), MemoryKind::Unknown);
        }
        assert_eq!(
            MemoryKind::classify(S3, u32::MAX, u32::MAX),
            MemoryKind::Unknown
        );
    }

    #[test]
    fn other_chips_have_no_map() {
        for chip in [None, Some(ChipId::Esp32C3), Some(ChipId::Unknown(9))] {
            assert_eq!(
                MemoryKind::classify(chip, 0x3FC9_0000, 4),
                MemoryKind::Unknown
            );
        }
    }

    #[test]
    fn totals_are_kept_per_kind() {
        let mut memory = MemorySummary::EMPTY;
        memory.add_other(MemoryKind::Dram, 8);
        memory.add_other(MemoryKind::Dram, 4);
        memory.add_other(MemoryKind::Unknown, 1);
        assert_eq!(memory.other(MemoryKind::Dram).segments, 2);
        assert_eq!(memory.other(MemoryKind::Dram).bytes, 12);
        assert_eq!(memory.other(MemoryKind::Unknown).bytes, 1);
        assert_eq!(memory.other(MemoryKind::Iram), RegionTotal::default());
    }
}
