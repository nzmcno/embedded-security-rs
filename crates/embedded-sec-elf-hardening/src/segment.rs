//! Program headers (`Elf32_Phdr` / `Elf64_Phdr`, System V gABI chapter 5, "Program Header").

use core::iter::FusedIterator;

use crate::ident::Class;
use crate::reader::Reader;

/// `PT_GNU_STACK`: stack permissions marker, a GNU extension described in `elf(5)`.
pub const PT_GNU_STACK: u32 = 0x6474_E551;

/// Segment type (`p_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SegmentType {
    /// `PT_NULL` (0).
    Null,
    /// `PT_LOAD` (1).
    Load,
    /// `PT_DYNAMIC` (2).
    Dynamic,
    /// `PT_INTERP` (3).
    Interp,
    /// `PT_NOTE` (4).
    Note,
    /// `PT_SHLIB` (5).
    Shlib,
    /// `PT_PHDR` (6).
    Phdr,
    /// `PT_TLS` (7).
    Tls,
    /// `PT_GNU_EH_FRAME` (0x6474E550).
    GnuEhFrame,
    /// `PT_GNU_STACK` (0x6474E551).
    GnuStack,
    /// `PT_GNU_RELRO` (0x6474E552).
    GnuRelro,
    /// `PT_GNU_PROPERTY` (0x6474E553).
    GnuProperty,
    /// Other `PT_LOOS..=PT_HIOS` (0x60000000..=0x6FFFFFFF).
    OsSpecific(u32),
    /// `PT_LOPROC..=PT_HIPROC` (0x70000000..=0x7FFFFFFF).
    ProcessorSpecific(u32),
    /// Any other value.
    Unknown(u32),
}

impl SegmentType {
    /// Decode a raw `p_type`.
    #[must_use]
    pub const fn from_raw(v: u32) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::Load,
            2 => Self::Dynamic,
            3 => Self::Interp,
            4 => Self::Note,
            5 => Self::Shlib,
            6 => Self::Phdr,
            7 => Self::Tls,
            0x6474_E550 => Self::GnuEhFrame,
            PT_GNU_STACK => Self::GnuStack,
            0x6474_E552 => Self::GnuRelro,
            0x6474_E553 => Self::GnuProperty,
            0x6000_0000..=0x6FFF_FFFF => Self::OsSpecific(v),
            0x7000_0000..=0x7FFF_FFFF => Self::ProcessorSpecific(v),
            other => Self::Unknown(other),
        }
    }

    /// Raw `p_type` (round-trips with [`SegmentType::from_raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Null => 0,
            Self::Load => 1,
            Self::Dynamic => 2,
            Self::Interp => 3,
            Self::Note => 4,
            Self::Shlib => 5,
            Self::Phdr => 6,
            Self::Tls => 7,
            Self::GnuEhFrame => 0x6474_E550,
            Self::GnuStack => PT_GNU_STACK,
            Self::GnuRelro => 0x6474_E552,
            Self::GnuProperty => 0x6474_E553,
            Self::OsSpecific(v) | Self::ProcessorSpecific(v) | Self::Unknown(v) => v,
        }
    }
}

/// Segment permission flags (`p_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SegmentFlags(pub u32);

impl SegmentFlags {
    /// `PF_X`.
    pub const EXECUTE: u32 = 0x1;
    /// `PF_W`.
    pub const WRITE: u32 = 0x2;
    /// `PF_R`.
    pub const READ: u32 = 0x4;

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
    /// `PF_R` set.
    #[must_use]
    pub const fn readable(self) -> bool {
        self.0 & Self::READ != 0
    }
    /// `PF_W` set.
    #[must_use]
    pub const fn writable(self) -> bool {
        self.0 & Self::WRITE != 0
    }
    /// `PF_X` set.
    #[must_use]
    pub const fn executable(self) -> bool {
        self.0 & Self::EXECUTE != 0
    }
}

/// One decoded program header, widened to 64-bit fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ProgramHeader {
    /// Zero-based index in the program header table.
    pub index: u32,
    /// `p_type`.
    pub kind: SegmentType,
    /// `p_flags`.
    pub flags: SegmentFlags,
    /// `p_offset`.
    pub offset: u64,
    /// `p_vaddr`.
    pub vaddr: u64,
    /// `p_paddr`.
    pub paddr: u64,
    /// `p_filesz`.
    pub filesz: u64,
    /// `p_memsz`.
    pub memsz: u64,
    /// `p_align`.
    pub align: u64,
}

impl ProgramHeader {
    /// `true` if `addr` lies in the `memsz` bytes starting at `vaddr`.
    ///
    /// Exact up to and including `u64::MAX`. A range that runs past the end of the address
    /// space does not wrap around to address 0.
    #[must_use]
    pub fn contains_vaddr(&self, addr: u64) -> bool {
        addr.checked_sub(self.vaddr)
            .is_some_and(|distance| distance < self.memsz)
    }

    /// `true` if both memory ranges share an address. Empty ranges overlap nothing; ranges
    /// do not wrap around, as in [`ProgramHeader::contains_vaddr`].
    #[must_use]
    pub fn overlaps_vaddr(&self, other: &Self) -> bool {
        // Two non-empty ranges overlap exactly when one contains the start of the other.
        self.memsz != 0
            && other.memsz != 0
            && (self.contains_vaddr(other.vaddr) || other.contains_vaddr(self.vaddr))
    }
}

/// Decode the program header at absolute file offset `off`.
pub(crate) fn read_program_header(
    r: &Reader<'_>,
    class: Class,
    off: u64,
    index: u32,
) -> Option<ProgramHeader> {
    // Field offsets: gABI Figure 5-1 (Elf32_Phdr) and the Elf64_Phdr layout, which
    // moves p_flags to offset 4.
    let (kind, flags, offset, vaddr, paddr, filesz, memsz, align) = match class {
        Class::Elf32 => (
            r.u32(off)?,
            r.u32(off.checked_add(24)?)?,
            r.word(class, off.checked_add(4)?)?,
            r.word(class, off.checked_add(8)?)?,
            r.word(class, off.checked_add(12)?)?,
            r.word(class, off.checked_add(16)?)?,
            r.word(class, off.checked_add(20)?)?,
            r.word(class, off.checked_add(28)?)?,
        ),
        Class::Elf64 => (
            r.u32(off)?,
            r.u32(off.checked_add(4)?)?,
            r.word(class, off.checked_add(8)?)?,
            r.word(class, off.checked_add(16)?)?,
            r.word(class, off.checked_add(24)?)?,
            r.word(class, off.checked_add(32)?)?,
            r.word(class, off.checked_add(40)?)?,
            r.word(class, off.checked_add(48)?)?,
        ),
    };
    Some(ProgramHeader {
        index,
        kind: SegmentType::from_raw(kind),
        flags: SegmentFlags(flags),
        offset,
        vaddr,
        paddr,
        filesz,
        memsz,
        align,
    })
}

/// Lazy iterator over the usable program headers of an [`crate::ElfFile`].
///
/// Yields at most [`crate::TableInfo::usable`] entries; the table's extent was validated
/// by [`crate::parse`], so iteration stops early only on an internal inconsistency.
#[derive(Debug, Clone)]
pub struct Segments<'a> {
    pub(crate) reader: Reader<'a>,
    pub(crate) class: Class,
    pub(crate) table_offset: u64,
    pub(crate) entry_size: u64,
    pub(crate) next: u32,
    pub(crate) count: u32,
}

impl Iterator for Segments<'_> {
    type Item = ProgramHeader;

    fn next(&mut self) -> Option<ProgramHeader> {
        if self.next >= self.count {
            return None;
        }
        let index = self.next;
        let rel = u64::from(index).checked_mul(self.entry_size);
        let ph = rel
            .and_then(|rel| self.table_offset.checked_add(rel))
            .and_then(|off| read_program_header(&self.reader, self.class, off, index));
        match ph {
            Some(ph) => {
                self.next = index.saturating_add(1);
                Some(ph)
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

impl FusedIterator for Segments<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::Endian;

    #[test]
    fn segment_type_round_trips() {
        for v in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 0x6000_0000, 0x6474_E550, 0x6474_E551,
            0x6474_E552, 0x6474_E553, 0x6FFF_FFFF, 0x7000_0000, 0x7FFF_FFFF, 0x8000_0000, u32::MAX]
        {
            assert_eq!(SegmentType::from_raw(v).to_raw(), v);
        }
        assert_eq!(SegmentType::from_raw(PT_GNU_STACK), SegmentType::GnuStack);
        assert_eq!(SegmentType::from_raw(8), SegmentType::Unknown(8));
        assert_eq!(SegmentType::from_raw(0x7000_0001), SegmentType::ProcessorSpecific(0x7000_0001));
    }

    #[test]
    fn flags() {
        let f = SegmentFlags(SegmentFlags::READ | SegmentFlags::WRITE | SegmentFlags::EXECUTE);
        assert!(f.readable() && f.writable() && f.executable());
        assert_eq!(f.bits(), 7);
        let rx = SegmentFlags(5);
        assert!(!rx.writable() && rx.executable());
    }

    #[test]
    fn decodes_elf32_and_elf64_layouts() {
        // ELF32 Phdr: type=1, offset=0x10, vaddr=0x20, paddr=0x30, filesz=0x40,
        // memsz=0x50, flags=5, align=4 (all u32 LE).
        let mut p32 = [0u8; 32];
        for (i, v) in [1u32, 0x10, 0x20, 0x30, 0x40, 0x50, 5, 4].iter().enumerate() {
            p32[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        let ph = read_program_header(&Reader::new(&p32, Endian::Little), Class::Elf32, 0, 3)
            .unwrap();
        assert_eq!(ph.index, 3);
        assert_eq!(ph.kind, SegmentType::Load);
        assert_eq!((ph.offset, ph.vaddr, ph.paddr), (0x10, 0x20, 0x30));
        assert_eq!((ph.filesz, ph.memsz, ph.align), (0x40, 0x50, 4));
        assert_eq!(ph.flags.bits(), 5);

        // ELF64 Phdr (big-endian): type=1 @0, flags=6 @4, offset @8, vaddr @16,
        // paddr @24, filesz @32, memsz @40, align @48.
        let mut p64 = [0u8; 56];
        p64[0..4].copy_from_slice(&1u32.to_be_bytes());
        p64[4..8].copy_from_slice(&6u32.to_be_bytes());
        for (i, v) in [0x100u64, 0x200, 0x300, 0x400, 0x500, 0x1000].iter().enumerate() {
            p64[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_be_bytes());
        }
        let ph = read_program_header(&Reader::new(&p64, Endian::Big), Class::Elf64, 0, 0)
            .unwrap();
        assert_eq!(ph.flags.bits(), 6);
        assert_eq!((ph.offset, ph.vaddr, ph.paddr), (0x100, 0x200, 0x300));
        assert_eq!((ph.filesz, ph.memsz, ph.align), (0x400, 0x500, 0x1000));
        assert!(read_program_header(&Reader::new(&p64[..55], Endian::Big), Class::Elf64, 0, 0)
            .is_none());
    }

    #[test]
    fn contains_vaddr_at_the_end_of_the_address_space() {
        let mut p32 = [0u8; 32];
        p32[0..4].copy_from_slice(&1u32.to_le_bytes());
        let mut ph = read_program_header(&Reader::new(&p32, Endian::Little), Class::Elf32, 0, 0)
            .unwrap();
        ph.vaddr = u64::MAX - 1;
        ph.memsz = 10;
        assert!(ph.contains_vaddr(u64::MAX - 1));
        assert!(ph.contains_vaddr(u64::MAX));
        assert!(!ph.contains_vaddr(0) && !ph.contains_vaddr(u64::MAX - 2)); // no wrap-around
        ph.memsz = 1;
        assert!(!ph.contains_vaddr(u64::MAX));
        ph.memsz = 0;
        assert!(!ph.contains_vaddr(u64::MAX - 1));
    }

    #[test]
    fn overlaps_vaddr_is_half_open_and_symmetric() {
        let zeros = [0u8; 32];
        let mut a = read_program_header(&Reader::new(&zeros, Endian::Little), Class::Elf32, 0, 0)
            .unwrap();
        a.vaddr = 0x1000;
        a.memsz = 0x100;
        let mut b = a;
        b.vaddr = 0x1100; // starts exactly where `a` ends
        assert!(!a.overlaps_vaddr(&b) && !b.overlaps_vaddr(&a));
        b.vaddr = 0x10FF; // one shared byte
        assert!(a.overlaps_vaddr(&b) && b.overlaps_vaddr(&a));
        b.vaddr = 0x1010; // inside `a`, but empty
        b.memsz = 0;
        assert!(!a.overlaps_vaddr(&b) && !b.overlaps_vaddr(&a));
        b.vaddr = 0x10FF;
        b.memsz = u64::MAX; // runs past the end of the address space
        assert!(a.overlaps_vaddr(&b) && b.overlaps_vaddr(&a));
        a.vaddr = u64::MAX; // the last address belongs to both
        a.memsz = 1;
        assert!(a.overlaps_vaddr(&b) && b.overlaps_vaddr(&a));
        assert!(a.overlaps_vaddr(&a));
    }
}
