//! Section headers (`Elf32_Shdr` / `Elf64_Shdr`, System V gABI chapter 4, "Sections").

use core::iter::FusedIterator;

use crate::ident::Class;
use crate::reader::Reader;

/// `SHN_UNDEF`: undefined / absent section index.
pub const SHN_UNDEF: u16 = 0;
/// `SHN_LORESERVE`: first reserved section index.
pub const SHN_LORESERVE: u16 = 0xFF00;
/// `SHN_XINDEX`: the real index is stored elsewhere (section 0 `sh_link` for `e_shstrndx`).
pub const SHN_XINDEX: u16 = 0xFFFF;
/// `PN_XNUM`: the real program header count is in section 0 `sh_info` (documented in
/// `elf(5)`, not in the gABI's "ELF Header" chapter).
pub const PN_XNUM: u16 = 0xFFFF;

/// Section type (`sh_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SectionType {
    /// `SHT_NULL` (0).
    Null,
    /// `SHT_PROGBITS` (1).
    ProgBits,
    /// `SHT_SYMTAB` (2): full (link-editing) symbol table.
    SymTab,
    /// `SHT_STRTAB` (3).
    StrTab,
    /// `SHT_RELA` (4).
    Rela,
    /// `SHT_HASH` (5).
    Hash,
    /// `SHT_DYNAMIC` (6).
    Dynamic,
    /// `SHT_NOTE` (7).
    Note,
    /// `SHT_NOBITS` (8): occupies no file space (e.g. `.bss`).
    NoBits,
    /// `SHT_REL` (9).
    Rel,
    /// `SHT_SHLIB` (10).
    Shlib,
    /// `SHT_DYNSYM` (11): dynamic-linking symbol table.
    DynSym,
    /// `SHT_INIT_ARRAY` (14).
    InitArray,
    /// `SHT_FINI_ARRAY` (15).
    FiniArray,
    /// `SHT_PREINIT_ARRAY` (16).
    PreInitArray,
    /// `SHT_GROUP` (17).
    Group,
    /// `SHT_SYMTAB_SHNDX` (18).
    SymTabShndx,
    /// `SHT_RELR` (19).
    Relr,
    /// `SHT_LOOS..=SHT_HIOS` (0x60000000..=0x6FFFFFFF).
    OsSpecific(u32),
    /// `SHT_LOPROC..=SHT_HIPROC` (0x70000000..=0x7FFFFFFF).
    ProcessorSpecific(u32),
    /// Any other value (including the application range `SHT_LOUSER..=SHT_HIUSER`).
    Unknown(u32),
}

impl SectionType {
    /// Decode a raw `sh_type`.
    #[must_use]
    pub const fn from_raw(v: u32) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::ProgBits,
            2 => Self::SymTab,
            3 => Self::StrTab,
            4 => Self::Rela,
            5 => Self::Hash,
            6 => Self::Dynamic,
            7 => Self::Note,
            8 => Self::NoBits,
            9 => Self::Rel,
            10 => Self::Shlib,
            11 => Self::DynSym,
            14 => Self::InitArray,
            15 => Self::FiniArray,
            16 => Self::PreInitArray,
            17 => Self::Group,
            18 => Self::SymTabShndx,
            19 => Self::Relr,
            0x6000_0000..=0x6FFF_FFFF => Self::OsSpecific(v),
            0x7000_0000..=0x7FFF_FFFF => Self::ProcessorSpecific(v),
            other => Self::Unknown(other),
        }
    }

    /// Raw `sh_type` (round-trips with [`SectionType::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Null => 0,
            Self::ProgBits => 1,
            Self::SymTab => 2,
            Self::StrTab => 3,
            Self::Rela => 4,
            Self::Hash => 5,
            Self::Dynamic => 6,
            Self::Note => 7,
            Self::NoBits => 8,
            Self::Rel => 9,
            Self::Shlib => 10,
            Self::DynSym => 11,
            Self::InitArray => 14,
            Self::FiniArray => 15,
            Self::PreInitArray => 16,
            Self::Group => 17,
            Self::SymTabShndx => 18,
            Self::Relr => 19,
            Self::OsSpecific(v) | Self::ProcessorSpecific(v) | Self::Unknown(v) => v,
        }
    }
}

/// Section attribute flags (`sh_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SectionFlags(pub u64);

impl SectionFlags {
    /// `SHF_WRITE`.
    pub const WRITE: u64 = 0x1;
    /// `SHF_ALLOC`.
    pub const ALLOC: u64 = 0x2;
    /// `SHF_EXECINSTR`.
    pub const EXECINSTR: u64 = 0x4;
    /// `SHF_COMPRESSED`: contents start with a compression header.
    pub const COMPRESSED: u64 = 0x800;

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }
    /// `SHF_WRITE` set.
    #[must_use]
    pub const fn writable(self) -> bool {
        self.0 & Self::WRITE != 0
    }
    /// `SHF_ALLOC` set.
    #[must_use]
    pub const fn allocated(self) -> bool {
        self.0 & Self::ALLOC != 0
    }
    /// `SHF_EXECINSTR` set.
    #[must_use]
    pub const fn executable(self) -> bool {
        self.0 & Self::EXECINSTR != 0
    }
    /// `SHF_COMPRESSED` set.
    #[must_use]
    pub const fn compressed(self) -> bool {
        self.0 & Self::COMPRESSED != 0
    }
}

/// One decoded section header, widened to 64-bit fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SectionHeader {
    /// Zero-based index in the section header table.
    pub index: u32,
    /// `sh_name`: offset into the section-name string table.
    pub name_offset: u32,
    /// `sh_type`.
    pub kind: SectionType,
    /// `sh_flags`.
    pub flags: SectionFlags,
    /// `sh_addr`.
    pub addr: u64,
    /// `sh_offset`.
    pub offset: u64,
    /// `sh_size`.
    pub size: u64,
    /// `sh_link`.
    pub link: u32,
    /// `sh_info`.
    pub info: u32,
    /// `sh_addralign`.
    pub addralign: u64,
    /// `sh_entsize`.
    pub entsize: u64,
}

impl SectionHeader {
    /// `true` if the section's bytes live in the file (`sh_type` is neither `SHT_NULL`
    /// nor `SHT_NOBITS`).
    #[must_use]
    pub fn occupies_file(&self) -> bool {
        !matches!(self.kind, SectionType::Null | SectionType::NoBits)
    }
}

/// Decode the section header at absolute file offset `off`.
pub(crate) fn read_section_header(
    r: &Reader<'_>,
    class: Class,
    off: u64,
    index: u32,
) -> Option<SectionHeader> {
    // Field offsets: gABI Figure 4-8 (Elf32_Shdr) and the Elf64_Shdr layout.
    // (name, type, flags, addr, offset, size, link, info, addralign, entsize)
    let at = |rel: u64| off.checked_add(rel);
    let o: [u64; 10] = match class {
        Class::Elf32 => [0, 4, 8, 12, 16, 20, 24, 28, 32, 36],
        Class::Elf64 => [0, 4, 8, 16, 24, 32, 40, 44, 48, 56],
    };
    Some(SectionHeader {
        index,
        name_offset: r.u32(at(o[0])?)?,
        kind: SectionType::from_raw(r.u32(at(o[1])?)?),
        flags: SectionFlags(r.word(class, at(o[2])?)?),
        addr: r.word(class, at(o[3])?)?,
        offset: r.word(class, at(o[4])?)?,
        size: r.word(class, at(o[5])?)?,
        link: r.u32(at(o[6])?)?,
        info: r.u32(at(o[7])?)?,
        addralign: r.word(class, at(o[8])?)?,
        entsize: r.word(class, at(o[9])?)?,
    })
}

/// Lazy iterator over the usable section headers of an [`crate::ElfFile`].
///
/// Yields at most [`crate::TableInfo::usable`] entries, starting with section 0.
#[derive(Debug, Clone)]
pub struct Sections<'a> {
    pub(crate) reader: Reader<'a>,
    pub(crate) class: Class,
    pub(crate) table_offset: u64,
    pub(crate) entry_size: u64,
    pub(crate) next: u32,
    pub(crate) count: u32,
}

impl Iterator for Sections<'_> {
    type Item = SectionHeader;

    fn next(&mut self) -> Option<SectionHeader> {
        if self.next >= self.count {
            return None;
        }
        let index = self.next;
        let sh = u64::from(index)
            .checked_mul(self.entry_size)
            .and_then(|rel| self.table_offset.checked_add(rel))
            .and_then(|off| read_section_header(&self.reader, self.class, off, index));
        match sh {
            Some(sh) => {
                self.next = index.saturating_add(1);
                Some(sh)
            }
            None => {
                self.next = self.count;
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::try_from(self.count.saturating_sub(self.next)).unwrap_or(usize::MAX);
        (0, Some(left))
    }
}

impl FusedIterator for Sections<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::Endian;

    #[test]
    fn section_type_round_trips() {
        for v in [0u32, 1, 2, 3, 8, 11, 12, 13, 18, 19, 20, 0x6000_0000, 0x6FFF_FFF5, 0x7000_0003,
            0x8000_0000, u32::MAX]
        {
            assert_eq!(SectionType::from_raw(v).to_raw(), v);
        }
        assert_eq!(SectionType::from_raw(12), SectionType::Unknown(12));
        assert_eq!(SectionType::from_raw(2), SectionType::SymTab);
        assert_eq!(SectionType::from_raw(11), SectionType::DynSym);
    }

    #[test]
    fn decodes_elf32_layout() {
        // Elf32_Shdr: name=1, type=1 (PROGBITS), flags=6 (ALLOC|EXECINSTR), addr=0x4008_0000,
        // offset=0x100, size=0x20, link=0, info=0, addralign=4, entsize=0 (u32 LE each).
        let mut s = [0u8; 40];
        for (i, v) in [1u32, 1, 6, 0x4008_0000, 0x100, 0x20, 0, 0, 4, 0].iter().enumerate() {
            s[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        let sh = read_section_header(&Reader::new(&s, Endian::Little), Class::Elf32, 0, 1).unwrap();
        assert_eq!(sh.name_offset, 1);
        assert_eq!(sh.kind, SectionType::ProgBits);
        assert!(sh.flags.allocated() && sh.flags.executable() && !sh.flags.writable());
        assert_eq!((sh.addr, sh.offset, sh.size), (0x4008_0000, 0x100, 0x20));
        assert_eq!(sh.addralign, 4);
        assert!(sh.occupies_file());
        assert!(read_section_header(&Reader::new(&s[..39], Endian::Little), Class::Elf32, 0, 1)
            .is_none());
    }

    #[test]
    fn decodes_elf64_layout() {
        // Elf64_Shdr: name u32 @0, type u32 @4, flags u64 @8, addr @16, offset @24,
        // size @32, link u32 @40, info u32 @44, addralign @48, entsize @56.
        let mut s = [0u8; 64];
        s[0..4].copy_from_slice(&7u32.to_le_bytes());
        s[4..8].copy_from_slice(&8u32.to_le_bytes()); // NOBITS
        s[8..16].copy_from_slice(&3u64.to_le_bytes()); // WRITE|ALLOC
        s[16..24].copy_from_slice(&0x1000u64.to_le_bytes());
        s[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
        s[32..40].copy_from_slice(&0x30u64.to_le_bytes());
        s[40..44].copy_from_slice(&5u32.to_le_bytes());
        s[44..48].copy_from_slice(&6u32.to_le_bytes());
        s[48..56].copy_from_slice(&8u64.to_le_bytes());
        s[56..64].copy_from_slice(&24u64.to_le_bytes());
        let sh = read_section_header(&Reader::new(&s, Endian::Little), Class::Elf64, 0, 2).unwrap();
        assert_eq!(sh.name_offset, 7);
        assert_eq!(sh.kind, SectionType::NoBits);
        assert!(!sh.occupies_file());
        assert_eq!((sh.addr, sh.offset, sh.size), (0x1000, 0x2000, 0x30));
        assert_eq!((sh.link, sh.info, sh.addralign, sh.entsize), (5, 6, 8, 24));
    }
}
