//! `e_ident` decoding (System V gABI, chapter 4, "ELF Identification").

use core::fmt;

use crate::error::Error;

/// `\x7FELF`, `e_ident[EI_MAG0..=EI_MAG3]`.
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
/// Size of `e_ident` (`EI_NIDENT`).
pub const EI_NIDENT: usize = 16;
/// `EV_CURRENT`, the only defined ELF version.
pub const EV_CURRENT: u32 = 1;

const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const EI_VERSION: usize = 6;
const EI_OSABI: usize = 7;
const EI_ABIVERSION: usize = 8;

/// File class (`e_ident[EI_CLASS]`): 32- or 64-bit object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// `ELFCLASS32` (1).
    Elf32,
    /// `ELFCLASS64` (2).
    Elf64,
}

impl Class {
    /// Size of the ELF file header for this class (52 or 64 bytes).
    #[must_use]
    pub const fn header_size(self) -> u16 {
        match self {
            Self::Elf32 => 52,
            Self::Elf64 => 64,
        }
    }

    /// Size of one program header entry (32 or 56 bytes).
    #[must_use]
    pub const fn program_header_size(self) -> u16 {
        match self {
            Self::Elf32 => 32,
            Self::Elf64 => 56,
        }
    }

    /// Size of one section header entry (40 or 64 bytes).
    #[must_use]
    pub const fn section_header_size(self) -> u16 {
        match self {
            Self::Elf32 => 40,
            Self::Elf64 => 64,
        }
    }

    /// Size of one symbol table entry (16 or 24 bytes).
    #[must_use]
    pub const fn symbol_size(self) -> u16 {
        match self {
            Self::Elf32 => 16,
            Self::Elf64 => 24,
        }
    }

    /// Raw `EI_CLASS` value.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Elf32 => 1,
            Self::Elf64 => 2,
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Elf32 => "ELF32",
            Self::Elf64 => "ELF64",
        })
    }
}

/// Data encoding (`e_ident[EI_DATA]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endian {
    /// `ELFDATA2LSB` (1): two's complement, little-endian.
    Little,
    /// `ELFDATA2MSB` (2): two's complement, big-endian.
    Big,
}

impl Endian {
    /// Raw `EI_DATA` value.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Little => 1,
            Self::Big => 2,
        }
    }
}

impl fmt::Display for Endian {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Little => "little-endian",
            Self::Big => "big-endian",
        })
    }
}

/// Operating system / ABI identification (`e_ident[EI_OSABI]`), values from the gABI
/// "ELF Identification" table. Values 64..=255 are architecture-specific and decode as
/// [`OsAbi::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OsAbi {
    /// 0: no extensions or unspecified (System V).
    SystemV,
    /// 1: Hewlett-Packard HP-UX.
    HpUx,
    /// 2: NetBSD.
    NetBsd,
    /// 3: GNU (historically "Linux").
    Gnu,
    /// 6: Sun Solaris.
    Solaris,
    /// 7: AIX.
    Aix,
    /// 8: IRIX.
    Irix,
    /// 9: FreeBSD.
    FreeBsd,
    /// 10: Compaq TRU64 UNIX.
    Tru64,
    /// 11: Novell Modesto.
    Modesto,
    /// 12: OpenBSD.
    OpenBsd,
    /// 13: OpenVMS.
    OpenVms,
    /// 14: HP Non-Stop Kernel.
    Nsk,
    /// 15: Amiga Research OS.
    Aros,
    /// 16: FenixOS.
    FenixOs,
    /// 17: Nuxi CloudABI.
    CloudAbi,
    /// 18: Stratus OpenVOS.
    OpenVos,
    /// Any other value (including architecture-specific 64..=255).
    Unknown(u8),
}

impl OsAbi {
    /// Decode a raw `EI_OSABI` byte.
    #[must_use]
    pub const fn from_raw(v: u8) -> Self {
        match v {
            0 => Self::SystemV,
            1 => Self::HpUx,
            2 => Self::NetBsd,
            3 => Self::Gnu,
            6 => Self::Solaris,
            7 => Self::Aix,
            8 => Self::Irix,
            9 => Self::FreeBsd,
            10 => Self::Tru64,
            11 => Self::Modesto,
            12 => Self::OpenBsd,
            13 => Self::OpenVms,
            14 => Self::Nsk,
            15 => Self::Aros,
            16 => Self::FenixOs,
            17 => Self::CloudAbi,
            18 => Self::OpenVos,
            other => Self::Unknown(other),
        }
    }

    /// Raw `EI_OSABI` byte (round-trips with [`OsAbi::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::SystemV => 0,
            Self::HpUx => 1,
            Self::NetBsd => 2,
            Self::Gnu => 3,
            Self::Solaris => 6,
            Self::Aix => 7,
            Self::Irix => 8,
            Self::FreeBsd => 9,
            Self::Tru64 => 10,
            Self::Modesto => 11,
            Self::OpenBsd => 12,
            Self::OpenVms => 13,
            Self::Nsk => 14,
            Self::Aros => 15,
            Self::FenixOs => 16,
            Self::CloudAbi => 17,
            Self::OpenVos => 18,
            Self::Unknown(v) => v,
        }
    }
}

/// Decoded `e_ident`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Ident {
    /// `EI_CLASS`.
    pub class: Class,
    /// `EI_DATA`.
    pub endian: Endian,
    /// `EI_VERSION` (should be 1).
    pub version: u8,
    /// `EI_OSABI`.
    pub os_abi: OsAbi,
    /// `EI_ABIVERSION`.
    pub abi_version: u8,
}

/// Decode the 16-byte `e_ident` array at the start of `data`.
///
/// # Errors
///
/// [`Error::Truncated`] if `data` is shorter than 16 bytes, [`Error::BadMagic`],
/// [`Error::InvalidClass`] or [`Error::InvalidEncoding`].
pub fn parse_ident(data: &[u8]) -> Result<Ident, Error> {
    let Some(ident) = data.first_chunk::<EI_NIDENT>() else {
        return Err(Error::Truncated { needed: EI_NIDENT, available: data.len() });
    };
    if ident[..4] != ELF_MAGIC {
        return Err(Error::BadMagic);
    }
    let class = match ident[EI_CLASS] {
        1 => Class::Elf32,
        2 => Class::Elf64,
        other => return Err(Error::InvalidClass(other)),
    };
    let endian = match ident[EI_DATA] {
        1 => Endian::Little,
        2 => Endian::Big,
        other => return Err(Error::InvalidEncoding(other)),
    };
    Ok(Ident {
        class,
        endian,
        version: ident[EI_VERSION],
        os_abi: OsAbi::from_raw(ident[EI_OSABI]),
        abi_version: ident[EI_ABIVERSION],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(class: u8, data: u8) -> [u8; 16] {
        // 7F 'E' 'L' 'F' | class | data | version 1 | OSABI 3 (GNU) | ABI version 0 | pad
        [0x7F, 0x45, 0x4C, 0x46, class, data, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    #[test]
    fn decodes_valid_ident() {
        let id = parse_ident(&ident(1, 1)).unwrap();
        assert_eq!(id.class, Class::Elf32);
        assert_eq!(id.endian, Endian::Little);
        assert_eq!(id.version, 1);
        assert_eq!(id.os_abi, OsAbi::Gnu);
        let id = parse_ident(&ident(2, 2)).unwrap();
        assert_eq!(id.class, Class::Elf64);
        assert_eq!(id.endian, Endian::Big);
    }

    #[test]
    fn rejects_bad_ident() {
        assert_eq!(parse_ident(&[]), Err(Error::Truncated { needed: 16, available: 0 }));
        assert_eq!(
            parse_ident(&ident(1, 1)[..15]),
            Err(Error::Truncated { needed: 16, available: 15 })
        );
        let mut bad = ident(1, 1);
        bad[1] = b'X';
        assert_eq!(parse_ident(&bad), Err(Error::BadMagic));
        assert_eq!(parse_ident(&ident(0, 1)), Err(Error::InvalidClass(0)));
        assert_eq!(parse_ident(&ident(3, 1)), Err(Error::InvalidClass(3)));
        assert_eq!(parse_ident(&ident(1, 0)), Err(Error::InvalidEncoding(0)));
        assert_eq!(parse_ident(&ident(1, 3)), Err(Error::InvalidEncoding(3)));
    }

    #[test]
    fn osabi_round_trips_all_bytes() {
        for v in 0..=u8::MAX {
            assert_eq!(OsAbi::from_raw(v).to_raw(), v);
        }
        assert_eq!(OsAbi::from_raw(4), OsAbi::Unknown(4));
        assert_eq!(OsAbi::from_raw(97), OsAbi::Unknown(97));
    }

    #[test]
    fn class_sizes_follow_the_gabi() {
        assert_eq!(Class::Elf32.header_size(), 52);
        assert_eq!(Class::Elf64.header_size(), 64);
        assert_eq!(Class::Elf32.program_header_size(), 32);
        assert_eq!(Class::Elf64.program_header_size(), 56);
        assert_eq!(Class::Elf32.section_header_size(), 40);
        assert_eq!(Class::Elf64.section_header_size(), 64);
        assert_eq!(Class::Elf32.symbol_size(), 16);
        assert_eq!(Class::Elf64.symbol_size(), 24);
    }
}
