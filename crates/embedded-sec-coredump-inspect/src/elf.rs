//! Bounded reader for the ELF32 core file inside the image.
//!
//! Field offsets: System V gABI, `Elf32_Ehdr` and `Elf32_Phdr`. ESP-IDF writes a little-endian
//! ELF32 file of type `ET_CORE` without sections (`src/core_dump_elf.c`, lines 98-191).

use core::slice::ChunksExact;

use crate::bytes::{available, saturating_u32, u16_at, u32_at};
use crate::chip::Architecture;

/// Most program headers that are read. Further ones raise a finding.
///
/// With `CONFIG_ESP_COREDUMP_CAPTURE_DRAM`, ESP-IDF writes one header per used heap block, so
/// large numbers are legitimate.
pub const MAX_PROGRAM_HEADERS: usize = 16_384;

const ELF_HEADER_LEN: usize = 52;
const PROGRAM_HEADER_LEN: usize = 32;
/// Magic, `ELFCLASS32`, `ELFDATA2LSB`.
const IDENT: [u8; 6] = [0x7F, b'E', b'L', b'F', 1, 1];

/// `ET_CORE`.
pub(crate) const ET_CORE: u16 = 4;
/// `PT_NULL`.
pub(crate) const PT_NULL: u32 = 0;
/// `PT_LOAD`.
pub(crate) const PT_LOAD: u32 = 1;
/// `PT_NOTE`.
pub(crate) const PT_NOTE: u32 = 4;

/// `true` if `data` starts with the ELF magic.
pub(crate) fn has_magic(data: &[u8]) -> bool {
    data.starts_with(b"\x7FELF")
}

/// Facts from the ELF header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CoreFileSummary {
    /// `e_type`. ESP-IDF writes 4 (`ET_CORE`).
    pub file_type: u16,
    /// `e_machine`.
    pub machine: u16,
    /// `e_phnum`, the stated number of program headers.
    pub program_headers: u16,
    /// Number of program headers that were read.
    pub program_headers_read: u32,
}

/// An ELF32 little-endian file with a plausible program header table position.
///
/// No `Debug`: the fields refer to captured memory.
#[derive(Clone, Copy)]
pub(crate) struct CoreFile<'a> {
    data: &'a [u8],
    /// From the program header table to the end of the data.
    table: &'a [u8],
    file_type: u16,
    machine: u16,
    table_offset: u32,
    declared: u16,
}

impl<'a> CoreFile<'a> {
    /// Read the ELF header. `None` if it is incomplete, not ELF32 little-endian, or places the
    /// program header table inside the ELF header.
    pub(crate) fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < ELF_HEADER_LEN || !data.starts_with(&IDENT) {
            return None;
        }
        let table_offset = u32_at(data, 28)?;
        let entry_size = usize::from(u16_at(data, 42)?);
        let declared = u16_at(data, 44)?;
        let table_start = usize::try_from(table_offset).ok()?;
        if declared != 0 && (entry_size != PROGRAM_HEADER_LEN || table_start < ELF_HEADER_LEN) {
            return None;
        }
        Some(Self {
            data,
            table: data.get(table_start..).unwrap_or(&[]),
            file_type: u16_at(data, 16)?,
            machine: u16_at(data, 18)?,
            table_offset,
            declared,
        })
    }

    pub(crate) const fn architecture(&self) -> Option<Architecture> {
        Architecture::from_elf_machine(self.machine)
    }

    /// Number of stated headers that lie inside the data.
    pub(crate) fn present_headers(&self) -> usize {
        usize::from(self.declared).min(self.table.len() / PROGRAM_HEADER_LEN)
    }

    /// Number of headers that [`CoreFile::program_headers`] yields.
    pub(crate) fn readable_headers(&self) -> usize {
        self.present_headers().min(MAX_PROGRAM_HEADERS)
    }

    pub(crate) fn summary(&self) -> CoreFileSummary {
        CoreFileSummary {
            file_type: self.file_type,
            machine: self.machine,
            program_headers: self.declared,
            program_headers_read: saturating_u32(self.readable_headers()),
        }
    }

    /// End of the stated program header table, relative to the start of the ELF file.
    pub(crate) fn table_end(&self) -> u64 {
        u64::from(self.table_offset) + u64::from(self.declared) * PROGRAM_HEADER_LEN as u64
    }

    /// Length of the supplied ELF data.
    pub(crate) fn data_len(&self) -> u64 {
        // usize has at most 64 bits on every supported target.
        self.data.len() as u64
    }

    pub(crate) fn program_headers(&self) -> ProgramHeaders<'a> {
        // `present_headers` fit into the table, so the product cannot overflow.
        let len = self.readable_headers() * PROGRAM_HEADER_LEN;
        let table: &'a [u8] = self.table;
        ProgramHeaders {
            entries: table
                .get(..len)
                .unwrap_or(&[])
                .chunks_exact(PROGRAM_HEADER_LEN),
        }
    }

    /// The part of a segment's file range that was supplied.
    pub(crate) fn segment_data(&self, header: &ProgramHeader) -> &'a [u8] {
        available(self.data, header.offset, header.file_size)
    }
}

/// One `Elf32_Phdr`, without the fields this crate does not use.
#[derive(Clone, Copy)]
pub(crate) struct ProgramHeader {
    pub(crate) kind: u32,
    pub(crate) offset: u32,
    pub(crate) address: u32,
    pub(crate) file_size: u32,
    pub(crate) memory_size: u32,
}

impl ProgramHeader {
    fn read(raw: &[u8]) -> Option<Self> {
        Some(Self {
            kind: u32_at(raw, 0)?,
            offset: u32_at(raw, 4)?,
            address: u32_at(raw, 8)?,
            file_size: u32_at(raw, 16)?,
            memory_size: u32_at(raw, 20)?,
        })
    }

    /// End of the file range, exclusive.
    pub(crate) const fn file_end(&self) -> u64 {
        self.offset as u64 + self.file_size as u64
    }

    /// End of the captured address range, exclusive.
    pub(crate) const fn address_end(&self) -> u64 {
        self.address as u64 + self.file_size as u64
    }

    /// `true` if the captured range contains `address`.
    pub(crate) const fn contains(&self, address: u32) -> bool {
        address >= self.address && (address as u64) < self.address_end()
    }

    /// `true` if both captured address ranges share a byte.
    pub(crate) const fn overlaps(&self, other: &Self) -> bool {
        self.file_size != 0
            && other.file_size != 0
            && (self.address as u64) < other.address_end()
            && (other.address as u64) < self.address_end()
    }
}

/// Iterator over the readable program headers.
#[derive(Clone)]
pub(crate) struct ProgramHeaders<'a> {
    entries: ChunksExact<'a, u8>,
}

impl Iterator for ProgramHeaders<'_> {
    type Item = ProgramHeader;

    fn next(&mut self) -> Option<ProgramHeader> {
        ProgramHeader::read(self.entries.next()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// ELF header stating `count` program headers at offset 52, followed by zeros.
    fn elf(count: u16, body: usize) -> Vec<u8> {
        let mut data = vec![0u8; ELF_HEADER_LEN + body];
        data[..6].copy_from_slice(&IDENT);
        data[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
        data[18..20].copy_from_slice(&0x5Eu16.to_le_bytes());
        data[28..32].copy_from_slice(&52u32.to_le_bytes());
        data[42..44].copy_from_slice(&32u16.to_le_bytes());
        data[44..46].copy_from_slice(&count.to_le_bytes());
        data
    }

    #[test]
    fn counts_only_complete_headers() {
        let data = elf(3, 2 * 32 + 31);
        let core = CoreFile::parse(&data).unwrap();
        assert_eq!(core.present_headers(), 2);
        assert_eq!(core.program_headers().count(), 2);
        assert_eq!(core.table_end(), 52 + 96);
        assert_eq!(core.architecture(), Some(Architecture::Xtensa));
    }

    #[test]
    fn stops_at_the_header_limit() {
        let count = MAX_PROGRAM_HEADERS + 1;
        let data = elf(u16::try_from(count).unwrap(), count * 32);
        let core = CoreFile::parse(&data).unwrap();
        assert_eq!(core.present_headers(), count);
        assert_eq!(core.program_headers().count(), MAX_PROGRAM_HEADERS);
    }

    #[test]
    fn rejects_unusable_headers() {
        let good = elf(1, 32);
        assert!(CoreFile::parse(&good).is_some());
        assert!(CoreFile::parse(&good[..51]).is_none());
        // Class 64-bit, big-endian, entry size 31, table inside the ELF header.
        for (offset, value) in [(4, 2), (5, 2), (42, 31), (28, 51)] {
            let mut bad = good.clone();
            bad[offset] = value;
            assert!(CoreFile::parse(&bad).is_none(), "offset {offset}");
        }
    }

    #[test]
    fn table_behind_the_data_yields_nothing() {
        let mut data = elf(1, 32);
        data[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        let core = CoreFile::parse(&data).unwrap();
        assert_eq!(core.present_headers(), 0);
        assert_eq!(core.program_headers().count(), 0);
        assert_eq!(core.table_end(), u64::from(u32::MAX) + 32);
    }

    #[test]
    fn address_ranges() {
        let header = |address, file_size| ProgramHeader {
            kind: PT_LOAD,
            offset: 0,
            address,
            file_size,
            memory_size: file_size,
        };
        let a = header(0x1000, 0x10);
        assert!(a.contains(0x1000) && a.contains(0x100F));
        assert!(!a.contains(0x0FFF) && !a.contains(0x1010));
        assert!(a.overlaps(&header(0x100F, 1)));
        assert!(!a.overlaps(&header(0x1010, 1)));
        assert!(!a.overlaps(&header(0x1008, 0)));
        // The end does not wrap around to address 0.
        let top = header(u32::MAX, u32::MAX);
        assert!(top.contains(u32::MAX) && !top.contains(0));
    }
}
