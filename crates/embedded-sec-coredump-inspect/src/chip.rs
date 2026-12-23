//! Chip ids in the version word and the CPU architecture they imply.
//!
//! Ids: ESP-IDF v6.1.1 `components/bootloader_support/include/esp_app_format.h`, lines 19-34,
//! and the root `Kconfig`, lines 161-176. `esp_chip_info.h` uses a different numbering.

/// CPU architecture of a chip or of an ELF core file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Architecture {
    /// Xtensa (`EM_XTENSA`, 0x5E).
    Xtensa,
    /// RISC-V (`EM_RISCV`, 0xF3).
    RiscV,
}

impl Architecture {
    /// Architecture for an ELF `e_machine` value, if ESP-IDF writes it into core dumps.
    #[must_use]
    pub const fn from_elf_machine(machine: u16) -> Option<Self> {
        match machine {
            0x5E => Some(Self::Xtensa),
            0xF3 => Some(Self::RiscV),
            _ => None,
        }
    }

    /// Whether `start..end` lies in the addresses that ESP-IDF uses for a constant frame in
    /// place of a damaged stack: `core_dump_port.c` in `src/port/xtensa` (:33-34) and
    /// `src/port/riscv` (:32-33).
    ///
    /// RISC-V used 0x2000_0000 up to v6.0. The frames lie one after the other from the start of
    /// the range, so 1 MiB is enough. The ESP32-S31, new in v6.1, has RAM at 0x2E00_0000 and
    /// 0x2F00_0000, which must not be taken for placeholders.
    pub(crate) fn is_placeholder(self, start: u32, end: u64) -> bool {
        let ranges: &[(u32, u32)] = match self {
            Self::Xtensa => &[(0x2000_0000, 0x3000_0000)],
            Self::RiscV => &[(0x7000_0000, 0x8000_0000), (0x2000_0000, 0x2010_0000)],
        };
        ranges
            .iter()
            .any(|&(low, high)| start >= low && end <= u64::from(high))
    }
}

/// Chip id from bits 16 to 31 of the version word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChipId {
    /// 0x0000.
    Esp32,
    /// 0x0002.
    Esp32S2,
    /// 0x0005.
    Esp32C3,
    /// 0x0009.
    Esp32S3,
    /// 0x000C.
    Esp32C2,
    /// 0x000D.
    Esp32C6,
    /// 0x0010.
    Esp32H2,
    /// 0x0012.
    Esp32P4,
    /// 0x0014.
    Esp32C61,
    /// 0x0017.
    Esp32C5,
    /// 0x0019.
    Esp32H21,
    /// 0x001C.
    Esp32H4,
    /// 0x0020.
    Esp32S31,
    /// Any other value.
    Unknown(u16),
}

impl ChipId {
    /// Decode a raw id.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            0x0000 => Self::Esp32,
            0x0002 => Self::Esp32S2,
            0x0005 => Self::Esp32C3,
            0x0009 => Self::Esp32S3,
            0x000C => Self::Esp32C2,
            0x000D => Self::Esp32C6,
            0x0010 => Self::Esp32H2,
            0x0012 => Self::Esp32P4,
            0x0014 => Self::Esp32C61,
            0x0017 => Self::Esp32C5,
            0x0019 => Self::Esp32H21,
            0x001C => Self::Esp32H4,
            0x0020 => Self::Esp32S31,
            other => Self::Unknown(other),
        }
    }

    /// Raw id (round-trips with [`ChipId::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::Esp32 => 0x0000,
            Self::Esp32S2 => 0x0002,
            Self::Esp32C3 => 0x0005,
            Self::Esp32S3 => 0x0009,
            Self::Esp32C2 => 0x000C,
            Self::Esp32C6 => 0x000D,
            Self::Esp32H2 => 0x0010,
            Self::Esp32P4 => 0x0012,
            Self::Esp32C61 => 0x0014,
            Self::Esp32C5 => 0x0017,
            Self::Esp32H21 => 0x0019,
            Self::Esp32H4 => 0x001C,
            Self::Esp32S31 => 0x0020,
            Self::Unknown(raw) => raw,
        }
    }

    /// CPU architecture, `None` for an unknown chip.
    #[must_use]
    pub const fn architecture(self) -> Option<Architecture> {
        match self {
            Self::Esp32 | Self::Esp32S2 | Self::Esp32S3 => Some(Architecture::Xtensa),
            Self::Unknown(_) => None,
            _ => Some(Architecture::RiscV),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_id_round_trips() {
        for raw in 0..=u16::MAX {
            assert_eq!(ChipId::from_raw(raw).to_raw(), raw);
        }
    }

    #[test]
    fn architectures() {
        assert_eq!(
            ChipId::from_raw(9).architecture(),
            Some(Architecture::Xtensa)
        );
        assert_eq!(
            ChipId::from_raw(5).architecture(),
            Some(Architecture::RiscV)
        );
        assert_eq!(ChipId::from_raw(0xFFFF).architecture(), None);
        assert_eq!(Architecture::from_elf_machine(0x28), None);
    }

    #[test]
    fn placeholder_addresses() {
        let xtensa = Architecture::Xtensa;
        assert!(xtensa.is_placeholder(0x2000_0000, 0x2000_0100));
        assert!(!xtensa.is_placeholder(0x7000_0000, 0x7000_0100));
        assert!(!xtensa.is_placeholder(0x2FFF_FFF0, 0x3000_0010));

        let riscv = Architecture::RiscV;
        assert!(riscv.is_placeholder(0x2000_0000, 0x2000_0094));
        assert!(riscv.is_placeholder(0x7000_0000, 0x7000_0094));
        // Internal RAM of the ESP32-S31 and of the ESP32-C3.
        assert!(!riscv.is_placeholder(0x2F00_0000, 0x2F00_0094));
        assert!(!riscv.is_placeholder(0x3FC8_0000, 0x3FC8_0094));
    }

    #[test]
    fn known_ids_match_esp_app_format() {
        let known = (0..=u16::MAX)
            .filter(|&raw| !matches!(ChipId::from_raw(raw), ChipId::Unknown(_)))
            .count();
        assert_eq!(known, 13);
        assert_eq!(ChipId::from_raw(0x0009), ChipId::Esp32S3);
        assert_eq!(ChipId::from_raw(0x0012), ChipId::Esp32P4);
    }
}
