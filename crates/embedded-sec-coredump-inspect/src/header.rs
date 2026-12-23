//! Image header and format versions.
//!
//! ESP-IDF v6.1.1 `components/espcoredump/include_core_dump/esp_core_dump_types.h`, lines
//! 64-71 (version word) and 125-129 (header). The older formats come from the same file at the
//! release tags listed in `docs/design.md`.

use crate::bytes::u32_at;
use crate::chip::ChipId;

/// Bytes needed to read `data_len` and the version word.
pub(crate) const MIN_HEADER_LEN: usize = 8;

/// Checksum at the end of the image. Both kinds detect damage, not tampering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChecksumKind {
    /// CRC-32/ISO-HDLC, 4 bytes, little-endian.
    Crc32,
    /// SHA-256 without a key, 32 bytes.
    Sha256,
}

impl ChecksumKind {
    /// Stored size in bytes.
    #[must_use]
    pub const fn byte_len(self) -> u32 {
        match self {
            Self::Crc32 => 4,
            Self::Sha256 => 32,
        }
    }
}

/// Dump format from bits 0 to 15 of the version word.
///
/// The release ranges are those whose tags were read, see `docs/design.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DumpVersion {
    /// 0x0001, ESP-IDF v4.0. Not an ELF file; the body is not analysed.
    Binary1,
    /// 0x0002, v4.1 to v5.1. Not an ELF file; the body is not analysed.
    Binary2,
    /// 0x0003, v5.2 to v5.5. Not an ELF file; the body is not analysed.
    Binary3,
    /// 0x0100, v4.1 to v5.1.
    ElfCrc32V1,
    /// 0x0101, v4.1 to v5.1.
    ElfSha256V1,
    /// 0x0102, v5.2 to v5.5.
    ElfCrc32V2,
    /// 0x0103, v5.2 to v5.5.
    ElfSha256V2,
    /// 0x0104, v6.0 and later. The only format v6.1.1 writes.
    ElfSha256V3,
    /// Any other value. Often not a core dump at all, or an encrypted one.
    Unknown(u16),
}

impl DumpVersion {
    /// Decode a raw format number.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            0x0001 => Self::Binary1,
            0x0002 => Self::Binary2,
            0x0003 => Self::Binary3,
            0x0100 => Self::ElfCrc32V1,
            0x0101 => Self::ElfSha256V1,
            0x0102 => Self::ElfCrc32V2,
            0x0103 => Self::ElfSha256V2,
            0x0104 => Self::ElfSha256V3,
            other => Self::Unknown(other),
        }
    }

    /// Raw format number (round-trips with [`DumpVersion::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::Binary1 => 0x0001,
            Self::Binary2 => 0x0002,
            Self::Binary3 => 0x0003,
            Self::ElfCrc32V1 => 0x0100,
            Self::ElfSha256V1 => 0x0101,
            Self::ElfCrc32V2 => 0x0102,
            Self::ElfSha256V2 => 0x0103,
            Self::ElfSha256V3 => 0x0104,
            Self::Unknown(raw) => raw,
        }
    }

    /// `true` if the body is an ELF core file, which this crate analyses.
    #[must_use]
    pub const fn is_elf(self) -> bool {
        matches!(
            self,
            Self::ElfCrc32V1
                | Self::ElfSha256V1
                | Self::ElfCrc32V2
                | Self::ElfSha256V2
                | Self::ElfSha256V3
        )
    }

    /// Checksum kind, `None` for an unknown format. A dump in format 0x0001 that was printed over
    /// UART has none, see [`crate::NotCheckedReason::ChecksumMaybeAbsent`].
    #[must_use]
    pub const fn checksum(self) -> Option<ChecksumKind> {
        match self {
            Self::Binary1
            | Self::Binary2
            | Self::Binary3
            | Self::ElfCrc32V1
            | Self::ElfCrc32V2 => Some(ChecksumKind::Crc32),
            Self::ElfSha256V1 | Self::ElfSha256V2 | Self::ElfSha256V3 => Some(ChecksumKind::Sha256),
            Self::Unknown(_) => None,
        }
    }

    /// Header size in bytes, `None` for an unknown format.
    #[must_use]
    pub const fn header_len(self) -> Option<u32> {
        match self {
            Self::Binary1 => Some(16),
            Self::Binary2 | Self::ElfCrc32V1 | Self::ElfSha256V1 => Some(20),
            Self::Binary3 | Self::ElfCrc32V2 | Self::ElfSha256V2 => Some(24),
            Self::ElfSha256V3 => Some(12),
            Self::Unknown(_) => None,
        }
    }

    /// Offset of the chip revision, for formats that have one.
    const fn chip_revision_offset(self) -> Option<usize> {
        match self {
            Self::Binary3 | Self::ElfCrc32V2 | Self::ElfSha256V2 => Some(20),
            Self::ElfSha256V3 => Some(8),
            _ => None,
        }
    }
}

/// Counts that formats before 0x0104 store in the header.
///
/// In ELF formats ESP-IDF writes 0 from v4.4 on; the notes hold the real numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LegacyCounts {
    /// Number of tasks.
    pub tasks: u32,
    /// Size of a task control block.
    pub control_block_size: u32,
    /// Number of memory segments. Absent in format 0x0001.
    pub memory_segments: Option<u32>,
}

/// Decoded image header. All values come from the image and are untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Header {
    /// Stated size of the image: header, body, padding and checksum.
    pub data_len: u32,
    /// Format.
    pub version: DumpVersion,
    /// Chip that wrote the dump.
    pub chip: ChipId,
    /// Chip revision (major * 100 + minor), if the format has it and it was supplied.
    pub chip_revision: Option<u32>,
    /// Counts, if the format has them and they were supplied.
    pub counts: Option<LegacyCounts>,
}

impl Header {
    /// Decode the header. `None` below 8 bytes; later fields are optional.
    pub(crate) fn read(image: &[u8]) -> Option<Self> {
        let data_len = u32_at(image, 0)?;
        let word = u32_at(image, 4)?;
        // Truncation is intended: low half is the format, high half the chip.
        let version = DumpVersion::from_raw((word & 0xFFFF) as u16);
        let chip = ChipId::from_raw((word >> 16) as u16);
        Some(Self {
            data_len,
            version,
            chip,
            chip_revision: version
                .chip_revision_offset()
                .and_then(|offset| u32_at(image, offset)),
            counts: LegacyCounts::read(image, version),
        })
    }

    /// The version word as stored: chip id and format.
    #[must_use]
    pub const fn version_word(&self) -> u32 {
        ((self.chip.to_raw() as u32) << 16) | self.version.to_raw() as u32
    }

    /// Bytes covered by the checksum, which is also its offset. `None` if the format is
    /// unknown or `data_len` cannot hold the header and the checksum.
    #[must_use]
    pub fn covered_len(&self) -> Option<u32> {
        let covered = self
            .data_len
            .checked_sub(self.version.checksum()?.byte_len())?;
        (covered >= self.version.header_len()?).then_some(covered)
    }
}

impl LegacyCounts {
    fn read(image: &[u8], version: DumpVersion) -> Option<Self> {
        let has_segments = match version {
            DumpVersion::Binary1 => false,
            DumpVersion::ElfSha256V3 | DumpVersion::Unknown(_) => return None,
            _ => true,
        };
        Some(Self {
            tasks: u32_at(image, 8)?,
            control_block_size: u32_at(image, 12)?,
            memory_segments: if has_segments {
                Some(u32_at(image, 16)?)
            } else {
                None
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_version_round_trips() {
        for raw in 0..=u16::MAX {
            assert_eq!(DumpVersion::from_raw(raw).to_raw(), raw);
        }
    }

    #[test]
    fn header_of_the_current_format() {
        let raw = [
            0x00, 0x10, 0x00, 0x00, // 0 data_len = 0x1000
            0x04, 0x01, 0x09, 0x00, // 4 format 0x0104, chip 0x0009
            0x02, 0x00, 0x00, 0x00, // 8 chip revision v0.2
        ];
        let header = Header::read(&raw).unwrap();
        assert_eq!(header.data_len, 0x1000);
        assert_eq!(header.version, DumpVersion::ElfSha256V3);
        assert_eq!(header.chip, ChipId::Esp32S3);
        assert_eq!(header.chip_revision, Some(2));
        assert_eq!(header.counts, None);
        assert_eq!(header.version_word(), 0x0009_0104);
        assert_eq!(header.covered_len(), Some(0x1000 - 32));
    }

    #[test]
    fn header_with_counts_and_revision() {
        let raw = [
            0x40, 0, 0, 0, // 0 data_len
            0x02, 0x01, 0x05, 0x00, // 4 format 0x0102, chip 0x0005
            3, 0, 0, 0, // 8 tasks
            4, 0, 0, 0, // 12 TCB size
            5, 0, 0, 0, // 16 segments
            101, 0, 0, 0, // 20 chip revision v1.1
        ];
        let header = Header::read(&raw).unwrap();
        assert_eq!(
            header.counts,
            Some(LegacyCounts {
                tasks: 3,
                control_block_size: 4,
                memory_segments: Some(5),
            })
        );
        assert_eq!(header.chip_revision, Some(101));
        // Cut before the revision: the counts remain, the revision is unknown.
        assert_eq!(Header::read(&raw[..23]).unwrap().chip_revision, None);
        assert!(Header::read(&raw[..23]).unwrap().counts.is_some());
        assert!(Header::read(&raw[..19]).unwrap().counts.is_none());
        assert_eq!(Header::read(&raw[..7]), None);
    }

    #[test]
    fn covered_len_needs_room_for_header_and_checksum() {
        let mut header = Header {
            data_len: 12 + 32,
            version: DumpVersion::ElfSha256V3,
            chip: ChipId::Esp32S3,
            chip_revision: None,
            counts: None,
        };
        assert_eq!(header.covered_len(), Some(12));
        header.data_len = 12 + 31;
        assert_eq!(header.covered_len(), None);
        header.data_len = 0;
        assert_eq!(header.covered_len(), None);
        header.data_len = u32::MAX;
        header.version = DumpVersion::Unknown(0x7777);
        assert_eq!(header.covered_len(), None);
    }
}
