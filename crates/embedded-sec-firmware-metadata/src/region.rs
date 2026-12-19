//! Caller-supplied memory regions that segments are allowed to load into.

/// Load addresses below this value are ESP-IDF "not loaded" segments (padding blocks at
/// address 0, reserved values such as 4); they are excluded from region and overlap checks.
pub const NON_LOADED_ADDR_LIMIT: u32 = 0x1000_0000;

/// Flash MMU page size used for the mapped-segment alignment check (64 KiB on ESP32-S3).
pub const MMU_PAGE_SIZE: u32 = 0x1_0000;

/// How a region is backed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegionKind {
    /// Mapped from flash through the cache MMU; data offset and load address must agree
    /// modulo [`MMU_PAGE_SIZE`].
    FlashMapped,
    /// Internal SRAM, copied by the bootloader.
    InternalRam,
    /// RTC memory, copied by the bootloader (skipped on deep-sleep wake).
    RtcRam,
}

/// A half-open address range `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LoadRegion {
    /// First address of the region.
    pub start: u32,
    /// One past the last address of the region.
    pub end: u32,
    /// Backing of the region.
    pub kind: RegionKind,
}

impl LoadRegion {
    /// Creates a region.
    #[must_use]
    pub const fn new(start: u32, end: u32, kind: RegionKind) -> Self {
        Self { start, end, kind }
    }

    /// `true` when `[addr, addr + len)` lies completely inside this region.
    ///
    /// Computed in `u64`, so it cannot overflow. A zero-length range is contained when
    /// `start <= addr <= end`.
    #[must_use]
    pub fn contains_range(&self, addr: u32, len: u32) -> bool {
        let s = u64::from(addr);
        let e = s + u64::from(len);
        s >= u64::from(self.start) && e <= u64::from(self.end)
    }
}

/// ESP32-S3 load regions taken from `components/soc/esp32s3/include/soc/soc.h`
/// (ESP-IDF release/v5.3, checked 2026-12-19): DROM, IROM, IRAM, DRAM, RTC fast memory
/// (shared by `SOC_RTC_IRAM_*` and `SOC_RTC_DRAM_*`) and RTC slow memory.
///
/// Advisory: derived from the SoC address map, not from the bootloader's acceptance
/// logic, and not verified on hardware.
pub const ESP32S3_LOAD_REGIONS: &[LoadRegion] = &[
    LoadRegion::new(0x3C00_0000, 0x3E00_0000, RegionKind::FlashMapped),
    LoadRegion::new(0x4200_0000, 0x4400_0000, RegionKind::FlashMapped),
    LoadRegion::new(0x4037_0000, 0x403E_0000, RegionKind::InternalRam),
    LoadRegion::new(0x3FC8_8000, 0x3FD0_0000, RegionKind::InternalRam),
    LoadRegion::new(0x600F_E000, 0x6010_0000, RegionKind::RtcRam),
    LoadRegion::new(0x5000_0000, 0x5000_2000, RegionKind::RtcRam),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containment_boundaries() {
        let r = LoadRegion::new(0x1000, 0x2000, RegionKind::InternalRam);
        assert!(r.contains_range(0x1000, 0x1000));
        assert!(!r.contains_range(0x1000, 0x1001));
        assert!(!r.contains_range(0x0FFF, 1));
        assert!(r.contains_range(0x1FFF, 1));
        assert!(!r.contains_range(0x2000, 1));
        assert!(r.contains_range(0x2000, 0));
        assert!(!r.contains_range(u32::MAX, u32::MAX));
    }

    #[test]
    fn esp32s3_regions_are_well_formed() {
        for r in ESP32S3_LOAD_REGIONS {
            assert!(r.start < r.end);
            assert!(r.start >= NON_LOADED_ADDR_LIMIT);
        }
    }
}
