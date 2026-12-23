//! Lenient view of a whole ELF file: header tables, name table and bounded accessors.

use core::fmt;

use crate::error::Error;
use crate::header::{parse_header, FileHeader};
use crate::ident::Class;
use crate::reader::{cstr_at, cstr_starts_with, Reader};
use crate::section::{
    read_section_header, SectionHeader, SectionType, Sections, PN_XNUM, SHN_LORESERVE, SHN_UNDEF,
    SHN_XINDEX,
};
use crate::segment::Segments;

/// Upper bounds on how many header-table entries the iterators visit.
///
/// The number of entries is also bounded by the file length, because only entries that
/// lie inside the file are ever visited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Most program headers visited by [`ElfFile::segments`].
    pub max_program_headers: u32,
    /// Most section headers visited by [`ElfFile::sections`].
    pub max_section_headers: u32,
}

impl Limits {
    /// 4096 program headers and 4096 section headers.
    pub const DEFAULT: Self = Self {
        max_program_headers: 4096,
        max_section_headers: 4096,
    };

    /// Replaces the program header limit.
    #[must_use]
    pub const fn with_max_program_headers(mut self, max: u32) -> Self {
        self.max_program_headers = max;
        self
    }

    /// Replaces the section header limit.
    #[must_use]
    pub const fn with_max_section_headers(mut self, max: u32) -> Self {
        self.max_section_headers = max;
        self
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Whether a header table could be located.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TableStatus {
    /// The file has no such table: its offset is zero, or `e_phnum` is zero.
    Absent,
    /// Every declared entry lies inside the file.
    Complete,
    /// The table runs past the end of the file; only the leading entries that fit are used.
    BeyondFile,
    /// The entry size is smaller than the class requires; no entry is used.
    EntryTooSmall,
    /// The real count is stored in section header 0 (extended numbering), which is missing,
    /// unreadable, not `SHT_NULL`, or holds no count; no entry is used.
    CountUnavailable,
}

/// Location and extent of a header table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TableInfo {
    /// Whether the table could be located.
    pub status: TableStatus,
    /// File offset (`e_phoff` / `e_shoff`).
    pub offset: u64,
    /// Entry size (`e_phentsize` / `e_shentsize`), used as the stride.
    pub entry_size: u16,
    /// Number of entries declared, after resolving extended numbering. Zero when the
    /// status is [`TableStatus::CountUnavailable`].
    pub declared: u64,
    /// Number of leading entries that lie completely inside the file.
    pub in_file: u64,
    /// Number of entries the iterator visits: `in_file` capped by [`Limits`].
    pub usable: u32,
}

impl TableInfo {
    /// `true` if [`Limits`] kept the iterator from visiting every entry in the file.
    #[must_use]
    pub fn is_limited(&self) -> bool {
        u64::from(self.usable) < self.in_file
    }

    /// `true` if the iterator visits every declared entry of an existing table.
    #[must_use]
    pub fn is_fully_visited(&self) -> bool {
        self.status == TableStatus::Complete && !self.is_limited()
    }

    fn locate(
        offset: u64,
        entry_size: u16,
        min_entry_size: u16,
        count: Option<u64>,
        limit: u32,
        file_len: u64,
    ) -> Self {
        let mut info = Self {
            status: TableStatus::Absent,
            offset,
            entry_size,
            declared: count.unwrap_or(0),
            in_file: 0,
            usable: 0,
        };
        if offset == 0 || count == Some(0) {
            return info;
        }
        if entry_size < min_entry_size {
            info.status = TableStatus::EntryTooSmall;
            return info;
        }
        let Some(declared) = count else {
            info.status = TableStatus::CountUnavailable;
            return info;
        };
        let room = file_len
            .saturating_sub(offset)
            .checked_div(u64::from(entry_size))
            .unwrap_or(0);
        info.in_file = declared.min(room);
        info.status = if info.in_file == declared {
            TableStatus::Complete
        } else {
            TableStatus::BeyondFile
        };
        info.usable = u32::try_from(info.in_file).unwrap_or(u32::MAX).min(limit);
        info
    }
}

/// State of the section-name string table (`e_shstrndx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameTableStatus {
    /// No section header table, or `e_shstrndx` is `SHN_UNDEF`: sections are unnamed.
    Absent,
    /// Names can be read.
    Valid,
    /// `e_shstrndx` is `SHN_XINDEX` but section header 0 does not supply an index.
    IndexUnavailable,
    /// The index is reserved or not below the number of sections in the file.
    IndexOutOfRange,
    /// The section is not of type `SHT_STRTAB`.
    WrongType,
    /// The section is compressed (`SHF_COMPRESSED`), which this crate does not decode.
    Compressed,
    /// The section's bytes lie beyond the end of the file.
    BeyondFile,
}

impl fmt::Display for NameTableStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "absent",
            Self::Valid => "valid",
            Self::IndexUnavailable => "extended index unavailable",
            Self::IndexOutOfRange => "index out of range",
            Self::WrongType => "not a string table",
            Self::Compressed => "compressed",
            Self::BeyondFile => "beyond end of file",
        })
    }
}

/// A parsed ELF file borrowing the caller's bytes. Created by [`parse`].
///
/// `Debug` prints decoded metadata only, never file contents.
#[derive(Clone, Copy)]
pub struct ElfFile<'a> {
    reader: Reader<'a>,
    header: FileHeader,
    program: TableInfo,
    sections: TableInfo,
    name_status: NameTableStatus,
    names: Option<&'a [u8]>,
}

impl fmt::Debug for ElfFile<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElfFile")
            .field("reader", &self.reader)
            .field("header", &self.header)
            .field("program_headers", &self.program)
            .field("section_headers", &self.sections)
            .field("section_names", &self.name_status)
            .finish()
    }
}

/// Decodes the ELF header and locates the header tables of the file `data`.
///
/// Extended numbering is resolved through section header 0: `e_shnum == 0` with a
/// non-zero `e_shoff` takes the count from `sh_size`, `e_shstrndx == SHN_XINDEX` takes the
/// index from `sh_link`, and `e_phnum == PN_XNUM` takes the count from `sh_info`.
///
/// Problems beyond the ELF header do not fail the call. They are visible through
/// [`ElfFile::program_headers`], [`ElfFile::section_headers`] and
/// [`ElfFile::section_names`], and [`crate::analyze`] turns them into findings.
///
/// # Errors
///
/// The errors of [`crate::parse_header`]: the ELF header itself cannot be decoded.
pub fn parse(data: &[u8], limits: Limits) -> Result<ElfFile<'_>, Error> {
    let header = parse_header(data)?;
    let reader = Reader::new(data, header.endian);
    let zero = section_zero(&reader, &header);

    let program_count = if header.phnum == PN_XNUM {
        zero.map(|s| u64::from(s.info)).filter(|&n| n != 0)
    } else {
        Some(u64::from(header.phnum))
    };
    // A non-zero `e_shoff` declares a table, which has at least section 0. A count of zero
    // in both places therefore hides the sections; it does not mean that there are none.
    let section_count = if header.shnum == 0 && header.shoff != 0 {
        zero.map(|s| s.size).filter(|&n| n != 0)
    } else {
        Some(u64::from(header.shnum))
    };

    let program = TableInfo::locate(
        header.phoff,
        header.phentsize,
        header.class.program_header_size(),
        program_count,
        limits.max_program_headers,
        reader.len(),
    );
    let sections = TableInfo::locate(
        header.shoff,
        header.shentsize,
        header.class.section_header_size(),
        section_count,
        limits.max_section_headers,
        reader.len(),
    );
    let (name_status, names) = locate_names(&reader, &header, &sections, zero);

    Ok(ElfFile {
        reader,
        header,
        program,
        sections,
        name_status,
        names,
    })
}

/// Section header 0, if it can carry extended-numbering values.
fn section_zero(reader: &Reader<'_>, header: &FileHeader) -> Option<SectionHeader> {
    if header.shoff == 0 || header.shentsize < header.class.section_header_size() {
        return None;
    }
    read_section_header(reader, header.class, header.shoff, 0)
        .filter(|s| s.kind == SectionType::Null)
}

fn section_at(
    reader: &Reader<'_>,
    class: Class,
    table: &TableInfo,
    index: u32,
) -> Option<SectionHeader> {
    if u64::from(index) >= table.in_file {
        return None;
    }
    let offset = u64::from(index)
        .checked_mul(u64::from(table.entry_size))?
        .checked_add(table.offset)?;
    read_section_header(reader, class, offset, index)
}

fn locate_names<'a>(
    reader: &Reader<'a>,
    header: &FileHeader,
    sections: &TableInfo,
    zero: Option<SectionHeader>,
) -> (NameTableStatus, Option<&'a [u8]>) {
    if sections.status == TableStatus::Absent || header.shstrndx == SHN_UNDEF {
        return (NameTableStatus::Absent, None);
    }
    let index = if header.shstrndx == SHN_XINDEX {
        match zero.map(|s| s.link) {
            Some(link) if link != 0 => link,
            _ => return (NameTableStatus::IndexUnavailable, None),
        }
    } else if header.shstrndx >= SHN_LORESERVE {
        return (NameTableStatus::IndexOutOfRange, None);
    } else {
        u32::from(header.shstrndx)
    };
    let Some(section) = section_at(reader, header.class, sections, index) else {
        return (NameTableStatus::IndexOutOfRange, None);
    };
    if section.kind != SectionType::StrTab {
        return (NameTableStatus::WrongType, None);
    }
    if section.flags.compressed() {
        return (NameTableStatus::Compressed, None);
    }
    match reader.slice(section.offset, section.size) {
        Some(names) => (NameTableStatus::Valid, Some(names)),
        None => (NameTableStatus::BeyondFile, None),
    }
}

impl<'a> ElfFile<'a> {
    /// The decoded ELF file header.
    #[must_use]
    pub const fn header(&self) -> &FileHeader {
        &self.header
    }

    /// Length of the supplied file in bytes.
    #[must_use]
    pub fn file_len(&self) -> u64 {
        self.reader.len()
    }

    /// Location and extent of the program header table.
    #[must_use]
    pub const fn program_headers(&self) -> &TableInfo {
        &self.program
    }

    /// Location and extent of the section header table.
    #[must_use]
    pub const fn section_headers(&self) -> &TableInfo {
        &self.sections
    }

    /// State of the section-name string table.
    #[must_use]
    pub const fn section_names(&self) -> NameTableStatus {
        self.name_status
    }

    /// Iterates over at most [`TableInfo::usable`] program headers.
    #[must_use]
    pub fn segments(&self) -> Segments<'a> {
        Segments {
            reader: self.reader,
            class: self.header.class,
            table_offset: self.program.offset,
            entry_size: u64::from(self.program.entry_size),
            next: 0,
            count: self.program.usable,
        }
    }

    /// Iterates over at most [`TableInfo::usable`] section headers, starting with section 0.
    #[must_use]
    pub fn sections(&self) -> Sections<'a> {
        Sections {
            reader: self.reader,
            class: self.header.class,
            table_offset: self.sections.offset,
            entry_size: u64::from(self.sections.entry_size),
            next: 0,
            count: self.sections.usable,
        }
    }

    /// Section header `index`, or `None` when it is not in the file.
    ///
    /// Direct access costs constant time, so it is not restricted by [`Limits`].
    #[must_use]
    pub fn section(&self, index: u32) -> Option<SectionHeader> {
        section_at(&self.reader, self.header.class, &self.sections, index)
    }

    /// Name of `section` without its terminator. The bytes are untrusted and may not be
    /// UTF-8.
    ///
    /// `None` when the name table is not [`NameTableStatus::Valid`], the offset is out of
    /// range, or no terminator occurs within [`crate::MAX_NAME_LEN`] bytes.
    #[must_use]
    pub fn section_name(&self, section: &SectionHeader) -> Option<&'a [u8]> {
        cstr_at(self.names?, section.name_offset)
    }

    /// Whether the name of `section` starts with `prefix`; costs O(`prefix.len()`).
    ///
    /// `None` when the name cannot be read: there is no usable name table, or the name lies
    /// outside it.
    pub(crate) fn section_name_starts_with(
        &self,
        section: &SectionHeader,
        prefix: &[u8],
    ) -> Option<bool> {
        let names = self.names?;
        // Offset 0 means "no name", also in an empty string table (gABI, "String Table").
        cstr_starts_with(names, section.name_offset, prefix)
            .or((section.name_offset == 0).then_some(false))
    }

    /// Bytes of `section` as stored in the file (still compressed if `SHF_COMPRESSED`).
    ///
    /// `None` when the section occupies no file space or lies beyond the end of the file.
    #[must_use]
    pub fn section_data(&self, section: &SectionHeader) -> Option<&'a [u8]> {
        if !section.occupies_file() {
            return None;
        }
        self.reader.slice(section.offset, section.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locate(offset: u64, entry: u16, count: Option<u64>, limit: u32, len: u64) -> TableInfo {
        TableInfo::locate(offset, entry, 32, count, limit, len)
    }

    #[test]
    fn absent_tables() {
        assert_eq!(locate(0, 32, Some(3), 10, 1000).status, TableStatus::Absent);
        assert_eq!(locate(52, 0, Some(0), 10, 1000).status, TableStatus::Absent);
        assert_eq!(locate(0, 32, None, 10, 1000).status, TableStatus::Absent);
    }

    #[test]
    fn exact_fit_and_one_byte_short() {
        // 3 entries * 32 bytes at offset 52 end at 148.
        let t = locate(52, 32, Some(3), 10, 148);
        assert_eq!((t.status, t.in_file, t.usable), (TableStatus::Complete, 3, 3));
        assert!(t.is_fully_visited());
        let t = locate(52, 32, Some(3), 10, 147);
        assert_eq!((t.status, t.in_file, t.usable), (TableStatus::BeyondFile, 2, 2));
        assert!(!t.is_fully_visited());
    }

    #[test]
    fn limit_boundaries() {
        let t = locate(52, 32, Some(3), 3, 148);
        assert!(!t.is_limited());
        let t = locate(52, 32, Some(3), 2, 148);
        assert_eq!((t.status, t.usable), (TableStatus::Complete, 2));
        assert!(t.is_limited() && !t.is_fully_visited());
        assert_eq!(locate(52, 32, Some(3), 0, 148).usable, 0);
    }

    #[test]
    fn hostile_values_do_not_overflow() {
        let t = locate(u64::MAX, 32, Some(u64::MAX), u32::MAX, 1000);
        assert_eq!((t.status, t.usable), (TableStatus::BeyondFile, 0));
        let t = locate(1, u16::MAX, Some(u64::MAX), u32::MAX, u64::MAX);
        assert_eq!(t.status, TableStatus::BeyondFile);
        assert_eq!(t.usable, u32::MAX);
    }

    #[test]
    fn entry_size_and_missing_count() {
        assert_eq!(locate(52, 31, Some(1), 10, 1000).status, TableStatus::EntryTooSmall);
        assert_eq!(locate(52, 31, None, 10, 1000).status, TableStatus::EntryTooSmall);
        assert_eq!(locate(52, 32, None, 10, 1000).status, TableStatus::CountUnavailable);
        // A larger entry size is a stride: (148 - 52) / 48 = 2 entries.
        assert_eq!(locate(52, 48, Some(2), 10, 148).usable, 2);
    }
}
