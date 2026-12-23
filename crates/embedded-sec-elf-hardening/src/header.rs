//! ELF file header (`Elf32_Ehdr` / `Elf64_Ehdr`, System V gABI chapter 4, "ELF Header").

use core::fmt;

use crate::error::Error;
use crate::ident::{parse_ident, Class, Endian, OsAbi};
use crate::reader::Reader;

/// Object file type (`e_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ElfType {
    /// `ET_NONE` (0).
    None,
    /// `ET_REL` (1): relocatable object.
    Relocatable,
    /// `ET_EXEC` (2): executable (fixed addresses; the usual ESP-IDF app/bootloader form).
    Executable,
    /// `ET_DYN` (3): shared object or position-independent executable.
    SharedObject,
    /// `ET_CORE` (4): core dump.
    Core,
    /// `ET_LOOS..=ET_HIOS` (0xFE00..=0xFEFF).
    OsSpecific(u16),
    /// `ET_LOPROC..=ET_HIPROC` (0xFF00..=0xFFFF).
    ProcessorSpecific(u16),
    /// Any other value.
    Unknown(u16),
}

impl ElfType {
    /// Decode a raw `e_type`.
    #[must_use]
    pub const fn from_raw(v: u16) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Relocatable,
            2 => Self::Executable,
            3 => Self::SharedObject,
            4 => Self::Core,
            0xFE00..=0xFEFF => Self::OsSpecific(v),
            0xFF00..=0xFFFF => Self::ProcessorSpecific(v),
            other => Self::Unknown(other),
        }
    }

    /// Raw `e_type` (round-trips with [`ElfType::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Relocatable => 1,
            Self::Executable => 2,
            Self::SharedObject => 3,
            Self::Core => 4,
            Self::OsSpecific(v) | Self::ProcessorSpecific(v) | Self::Unknown(v) => v,
        }
    }
}

/// Target architecture (`e_machine`). A selection of the gABI machine table; every other
/// value decodes as [`Machine::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Machine {
    /// `EM_NONE` (0).
    None,
    /// `EM_SPARC` (2).
    Sparc,
    /// `EM_386` (3).
    X86,
    /// `EM_68K` (4).
    M68k,
    /// `EM_MIPS` (8).
    Mips,
    /// `EM_PPC` (20).
    PowerPc,
    /// `EM_PPC64` (21).
    PowerPc64,
    /// `EM_S390` (22).
    S390,
    /// `EM_ARM` (40).
    Arm,
    /// `EM_SH` (42).
    SuperH,
    /// `EM_SPARCV9` (43).
    SparcV9,
    /// `EM_IA_64` (50).
    Ia64,
    /// `EM_X86_64` (62).
    X86_64,
    /// `EM_AVR` (83).
    Avr,
    /// `EM_XTENSA` (94): Tensilica Xtensa (ESP32, ESP32-S2, ESP32-S3).
    Xtensa,
    /// `EM_MSP430` (105).
    Msp430,
    /// `EM_AARCH64` (183).
    AArch64,
    /// `EM_RISCV` (243): RISC-V (ESP32-C2/C3/C5/C6/H2/P4, among others).
    RiscV,
    /// `EM_BPF` (247).
    Bpf,
    /// `EM_LOONGARCH` (258).
    LoongArch,
    /// Any other value.
    Unknown(u16),
}

impl Machine {
    /// Decode a raw `e_machine`.
    #[must_use]
    pub const fn from_raw(v: u16) -> Self {
        match v {
            0 => Self::None,
            2 => Self::Sparc,
            3 => Self::X86,
            4 => Self::M68k,
            8 => Self::Mips,
            20 => Self::PowerPc,
            21 => Self::PowerPc64,
            22 => Self::S390,
            40 => Self::Arm,
            42 => Self::SuperH,
            43 => Self::SparcV9,
            50 => Self::Ia64,
            62 => Self::X86_64,
            83 => Self::Avr,
            94 => Self::Xtensa,
            105 => Self::Msp430,
            183 => Self::AArch64,
            243 => Self::RiscV,
            247 => Self::Bpf,
            258 => Self::LoongArch,
            other => Self::Unknown(other),
        }
    }

    /// Raw `e_machine` (round-trips with [`Machine::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Sparc => 2,
            Self::X86 => 3,
            Self::M68k => 4,
            Self::Mips => 8,
            Self::PowerPc => 20,
            Self::PowerPc64 => 21,
            Self::S390 => 22,
            Self::Arm => 40,
            Self::SuperH => 42,
            Self::SparcV9 => 43,
            Self::Ia64 => 50,
            Self::X86_64 => 62,
            Self::Avr => 83,
            Self::Xtensa => 94,
            Self::Msp430 => 105,
            Self::AArch64 => 183,
            Self::RiscV => 243,
            Self::Bpf => 247,
            Self::LoongArch => 258,
            Self::Unknown(v) => v,
        }
    }

    /// Short human-readable name; `None` for [`Machine::Unknown`].
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::None => "none",
            Self::Sparc => "SPARC",
            Self::X86 => "Intel 80386",
            Self::M68k => "Motorola 68000",
            Self::Mips => "MIPS",
            Self::PowerPc => "PowerPC",
            Self::PowerPc64 => "PowerPC64",
            Self::S390 => "IBM S/390",
            Self::Arm => "ARM",
            Self::SuperH => "SuperH",
            Self::SparcV9 => "SPARC V9",
            Self::Ia64 => "IA-64",
            Self::X86_64 => "x86-64",
            Self::Avr => "AVR",
            Self::Xtensa => "Xtensa",
            Self::Msp430 => "MSP430",
            Self::AArch64 => "AArch64",
            Self::RiscV => "RISC-V",
            Self::Bpf => "BPF",
            Self::LoongArch => "LoongArch",
            Self::Unknown(_) => return None,
        })
    }
}

impl fmt::Display for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "unknown machine {}", self.to_raw()),
        }
    }
}

/// Decoded ELF file header, widened to 64-bit offsets/addresses for both classes.
///
/// Raw counts (`phnum`, `shnum`, `shstrndx`) are reported exactly as stored; extended
/// numbering is resolved by [`crate::parse`] (see [`crate::ElfFile::program_headers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FileHeader {
    /// `EI_CLASS`.
    pub class: Class,
    /// `EI_DATA`.
    pub endian: Endian,
    /// `EI_VERSION`.
    pub ident_version: u8,
    /// `EI_OSABI`.
    pub os_abi: OsAbi,
    /// `EI_ABIVERSION`.
    pub abi_version: u8,
    /// `e_type`.
    pub elf_type: ElfType,
    /// `e_machine`.
    pub machine: Machine,
    /// `e_version`.
    pub version: u32,
    /// `e_entry`.
    pub entry: u64,
    /// `e_phoff`.
    pub phoff: u64,
    /// `e_shoff`.
    pub shoff: u64,
    /// `e_flags` (processor-specific).
    pub flags: u32,
    /// `e_ehsize`.
    pub ehsize: u16,
    /// `e_phentsize`.
    pub phentsize: u16,
    /// `e_phnum` (raw; `0xFFFF` means `PN_XNUM`).
    pub phnum: u16,
    /// `e_shentsize`.
    pub shentsize: u16,
    /// `e_shnum` (raw; 0 with non-zero `e_shoff` means "see section 0").
    pub shnum: u16,
    /// `e_shstrndx` (raw; `0xFFFF` means `SHN_XINDEX`).
    pub shstrndx: u16,
}

/// Decode the ELF file header at the start of `data`.
///
/// Only the fixed header is read; nothing is validated beyond `e_ident`.
///
/// # Errors
///
/// [`Error::Truncated`] when `data` is shorter than the class's header (52/64 bytes),
/// plus every error of [`crate::parse_ident`].
pub fn parse_header(data: &[u8]) -> Result<FileHeader, Error> {
    let id = parse_ident(data)?;
    let needed = usize::from(id.class.header_size());
    if data.len() < needed {
        return Err(Error::Truncated { needed, available: data.len() });
    }
    let r = Reader::new(data, id.endian);
    let truncated = Error::Truncated { needed, available: data.len() };
    // Field offsets: gABI Figure 4-3 (Elf32_Ehdr) and its 64-bit counterpart.
    let (entry, phoff, shoff, tail) = match id.class {
        Class::Elf32 => (r.word(id.class, 24), r.word(id.class, 28), r.word(id.class, 32), 36),
        Class::Elf64 => (r.word(id.class, 24), r.word(id.class, 32), r.word(id.class, 40), 48),
    };
    let hdr = (|| {
        Some(FileHeader {
            class: id.class,
            endian: id.endian,
            ident_version: id.version,
            os_abi: id.os_abi,
            abi_version: id.abi_version,
            elf_type: ElfType::from_raw(r.u16(16)?),
            machine: Machine::from_raw(r.u16(18)?),
            version: r.u32(20)?,
            entry: entry?,
            phoff: phoff?,
            shoff: shoff?,
            flags: r.u32(tail)?,
            ehsize: r.u16(tail + 4)?,
            phentsize: r.u16(tail + 6)?,
            phnum: r.u16(tail + 8)?,
            shentsize: r.u16(tail + 10)?,
            shnum: r.u16(tail + 12)?,
            shstrndx: r.u16(tail + 14)?,
        })
    })();
    // Unreachable in practice: the length check above covers every read.
    hdr.ok_or(truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_type_round_trips() {
        for v in 0..=u16::MAX {
            assert_eq!(ElfType::from_raw(v).to_raw(), v);
        }
        assert_eq!(ElfType::from_raw(2), ElfType::Executable);
        assert_eq!(ElfType::from_raw(5), ElfType::Unknown(5));
        assert_eq!(ElfType::from_raw(0xFE10), ElfType::OsSpecific(0xFE10));
        assert_eq!(ElfType::from_raw(0xFFFF), ElfType::ProcessorSpecific(0xFFFF));
    }

    #[test]
    fn machine_round_trips_and_names() {
        for v in 0..=u16::MAX {
            assert_eq!(Machine::from_raw(v).to_raw(), v);
        }
        assert_eq!(Machine::from_raw(94), Machine::Xtensa);
        assert_eq!(Machine::from_raw(243), Machine::RiscV);
        assert_eq!(Machine::from_raw(62), Machine::X86_64);
        assert_eq!(Machine::from_raw(9999), Machine::Unknown(9999));
        assert_eq!(Machine::Xtensa.name(), Some("Xtensa"));
        assert_eq!(Machine::Unknown(1).name(), None);
    }

    #[test]
    fn header_too_short_for_class() {
        // Valid ELF64 ident but only 63 bytes.
        let mut d = [0u8; 63];
        d[..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        assert_eq!(parse_header(&d), Err(Error::Truncated { needed: 64, available: 63 }));
    }
}
