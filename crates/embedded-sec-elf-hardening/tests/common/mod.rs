//! Synthetic ELF fixtures. Nothing here was taken from a real binary.
//!
//! Two fixtures are spelled out byte by byte ([`XTENSA32`], [`X86_64`]); everything else
//! comes from [`Builder`], which lays a file out as
//! `ELF header | program headers | section contents | section headers`.
#![allow(dead_code)]

use embedded_sec_elf_hardening::{analyze, parse, Analysis, Limits, Policy};

pub const EM_X86_64: u16 = 62;
pub const EM_XTENSA: u16 = 94;
pub const EM_RISCV: u16 = 243;

pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_NOTE: u32 = 4;
pub const PT_GNU_STACK: u32 = 0x6474_E551;

pub const R: u32 = 4;
pub const RW: u32 = 6;
pub const RX: u32 = 5;
pub const RWX: u32 = 7;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_DYNSYM: u32 = 11;

pub const SHF_WRITE: u64 = 1;
pub const SHF_ALLOC: u64 = 2;
pub const SHF_EXECINSTR: u64 = 4;
pub const SHF_COMPRESSED: u64 = 0x800;

/// ELF32 little-endian Xtensa `ET_EXEC` with two `PT_LOAD` segments and no sections.
/// 52 (header) + 2 * 32 (program headers) + 8 (contents) = 124 bytes.
#[rustfmt::skip]
pub const XTENSA32: &[u8] = &[
    // --- Elf32_Ehdr, offset 0 ---
    0x7F, b'E', b'L', b'F', // EI_MAG0..3
    1,                      // EI_CLASS = ELFCLASS32
    1,                      // EI_DATA = ELFDATA2LSB
    1,                      // EI_VERSION = EV_CURRENT
    0,                      // EI_OSABI = none
    0,                      // EI_ABIVERSION
    0, 0, 0, 0, 0, 0, 0,    // EI_PAD
    0x02, 0x00,             // 16: e_type = ET_EXEC
    0x5E, 0x00,             // 18: e_machine = 94 = EM_XTENSA
    0x01, 0x00, 0x00, 0x00, // 20: e_version = 1
    0x04, 0x00, 0x08, 0x40, // 24: e_entry = 0x40080004
    0x34, 0x00, 0x00, 0x00, // 28: e_phoff = 52
    0x00, 0x00, 0x00, 0x00, // 32: e_shoff = 0 (no sections)
    0x00, 0x03, 0x00, 0x00, // 36: e_flags = 0x300
    0x34, 0x00,             // 40: e_ehsize = 52
    0x20, 0x00,             // 42: e_phentsize = 32
    0x02, 0x00,             // 44: e_phnum = 2
    0x28, 0x00,             // 46: e_shentsize = 40
    0x00, 0x00,             // 48: e_shnum = 0
    0x00, 0x00,             // 50: e_shstrndx = SHN_UNDEF
    // --- Elf32_Phdr 0, offset 52: code ---
    0x01, 0x00, 0x00, 0x00, // p_type = PT_LOAD
    0x74, 0x00, 0x00, 0x00, // p_offset = 116
    0x00, 0x00, 0x08, 0x40, // p_vaddr = 0x40080000
    0x00, 0x00, 0x08, 0x40, // p_paddr = 0x40080000
    0x08, 0x00, 0x00, 0x00, // p_filesz = 8
    0x08, 0x00, 0x00, 0x00, // p_memsz = 8
    0x05, 0x00, 0x00, 0x00, // p_flags = PF_R | PF_X
    0x04, 0x00, 0x00, 0x00, // p_align = 4
    // --- Elf32_Phdr 1, offset 84: zero-initialised data ---
    0x01, 0x00, 0x00, 0x00, // p_type = PT_LOAD
    0x00, 0x00, 0x00, 0x00, // p_offset = 0
    0x00, 0x00, 0xFB, 0x3F, // p_vaddr = 0x3FFB0000
    0x00, 0x00, 0xFB, 0x3F, // p_paddr = 0x3FFB0000
    0x00, 0x00, 0x00, 0x00, // p_filesz = 0
    0x00, 0x01, 0x00, 0x00, // p_memsz = 256
    0x06, 0x00, 0x00, 0x00, // p_flags = PF_R | PF_W
    0x04, 0x00, 0x00, 0x00, // p_align = 4
    // --- contents of segment 0, offset 116: filler, not instructions ---
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
];

/// ELF64 little-endian x86-64 `ET_DYN` with a writable and executable `PT_LOAD`, an
/// executable `PT_GNU_STACK`, `.debug_info` and `.symtab`.
///
/// Offsets: header 0, program headers 64, `.symtab` 176, `.strtab` 224, `.shstrtab` 230,
/// `.debug_info` 269, section headers 272 (5 * 64 bytes), end 592.
#[rustfmt::skip]
pub const X86_64: &[u8] = &[
    // --- Elf64_Ehdr, offset 0 ---
    0x7F, b'E', b'L', b'F', // EI_MAG0..3
    2, 1, 1, 0, 0,          // ELFCLASS64, ELFDATA2LSB, EV_CURRENT, OSABI none, ABI version 0
    0, 0, 0, 0, 0, 0, 0,    // EI_PAD
    0x03, 0x00,             // 16: e_type = ET_DYN
    0x3E, 0x00,             // 18: e_machine = 62 = EM_X86_64
    0x01, 0x00, 0x00, 0x00, // 20: e_version = 1
    0x40, 0x10, 0, 0, 0, 0, 0, 0, // 24: e_entry = 0x1040
    0x40, 0x00, 0, 0, 0, 0, 0, 0, // 32: e_phoff = 64
    0x10, 0x01, 0, 0, 0, 0, 0, 0, // 40: e_shoff = 272
    0x00, 0x00, 0x00, 0x00, // 48: e_flags = 0
    0x40, 0x00,             // 52: e_ehsize = 64
    0x38, 0x00,             // 54: e_phentsize = 56
    0x02, 0x00,             // 56: e_phnum = 2
    0x40, 0x00,             // 58: e_shentsize = 64
    0x05, 0x00,             // 60: e_shnum = 5
    0x04, 0x00,             // 62: e_shstrndx = 4
    // --- Elf64_Phdr 0, offset 64 ---
    0x01, 0x00, 0x00, 0x00, // p_type = PT_LOAD
    0x07, 0x00, 0x00, 0x00, // p_flags = PF_R | PF_W | PF_X
    0x00, 0x00, 0, 0, 0, 0, 0, 0, // p_offset = 0
    0x00, 0x10, 0, 0, 0, 0, 0, 0, // p_vaddr = 0x1000
    0x00, 0x10, 0, 0, 0, 0, 0, 0, // p_paddr = 0x1000
    0x50, 0x02, 0, 0, 0, 0, 0, 0, // p_filesz = 592
    0x50, 0x02, 0, 0, 0, 0, 0, 0, // p_memsz = 592
    0x00, 0x10, 0, 0, 0, 0, 0, 0, // p_align = 0x1000
    // --- Elf64_Phdr 1, offset 120 ---
    0x51, 0xE5, 0x74, 0x64, // p_type = PT_GNU_STACK (0x6474E551)
    0x07, 0x00, 0x00, 0x00, // p_flags = PF_R | PF_W | PF_X
    0, 0, 0, 0, 0, 0, 0, 0, // p_offset
    0, 0, 0, 0, 0, 0, 0, 0, // p_vaddr
    0, 0, 0, 0, 0, 0, 0, 0, // p_paddr
    0, 0, 0, 0, 0, 0, 0, 0, // p_filesz
    0, 0, 0, 0, 0, 0, 0, 0, // p_memsz
    0x10, 0, 0, 0, 0, 0, 0, 0, // p_align = 16
    // --- .symtab, offset 176: two Elf64_Sym ---
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // entry 0: reserved, all zero
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x01, 0x00, 0x00, 0x00, // entry 1: st_name = 1 ("main")
    0x12,                   // st_info = STB_GLOBAL << 4 | STT_FUNC
    0x00,                   // st_other
    0x01, 0x00,             // st_shndx = 1
    0x40, 0x10, 0, 0, 0, 0, 0, 0, // st_value = 0x1040
    0x04, 0x00, 0, 0, 0, 0, 0, 0, // st_size = 4
    // --- .strtab, offset 224: 6 bytes ---
    0, b'm', b'a', b'i', b'n', 0,
    // --- .shstrtab, offset 230: 39 bytes ---
    0,                                                             // 0: ""
    b'.', b'd', b'e', b'b', b'u', b'g', b'_', b'i', b'n', b'f', b'o', 0, // 1
    b'.', b's', b'y', b'm', b't', b'a', b'b', 0,                   // 13
    b'.', b's', b't', b'r', b't', b'a', b'b', 0,                   // 21
    b'.', b's', b'h', b's', b't', b'r', b't', b'a', b'b', 0,       // 29
    // --- .debug_info, offset 269: 3 filler bytes ---
    0xDD, 0xDD, 0xDD,
    // --- Elf64_Shdr 0, offset 272: SHT_NULL ---
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // --- Elf64_Shdr 1, offset 336: .debug_info ---
    0x01, 0x00, 0x00, 0x00, // sh_name = 1
    0x01, 0x00, 0x00, 0x00, // sh_type = SHT_PROGBITS
    0, 0, 0, 0, 0, 0, 0, 0, // sh_flags
    0, 0, 0, 0, 0, 0, 0, 0, // sh_addr
    0x0D, 0x01, 0, 0, 0, 0, 0, 0, // sh_offset = 269
    0x03, 0x00, 0, 0, 0, 0, 0, 0, // sh_size = 3
    0, 0, 0, 0,             // sh_link
    0, 0, 0, 0,             // sh_info
    0x01, 0, 0, 0, 0, 0, 0, 0, // sh_addralign = 1
    0, 0, 0, 0, 0, 0, 0, 0, // sh_entsize
    // --- Elf64_Shdr 2, offset 400: .symtab ---
    0x0D, 0x00, 0x00, 0x00, // sh_name = 13
    0x02, 0x00, 0x00, 0x00, // sh_type = SHT_SYMTAB
    0, 0, 0, 0, 0, 0, 0, 0, // sh_flags
    0, 0, 0, 0, 0, 0, 0, 0, // sh_addr
    0xB0, 0x00, 0, 0, 0, 0, 0, 0, // sh_offset = 176
    0x30, 0x00, 0, 0, 0, 0, 0, 0, // sh_size = 48
    0x03, 0x00, 0x00, 0x00, // sh_link = 3 (.strtab)
    0x01, 0x00, 0x00, 0x00, // sh_info = 1 (first non-local symbol)
    0x08, 0, 0, 0, 0, 0, 0, 0, // sh_addralign = 8
    0x18, 0, 0, 0, 0, 0, 0, 0, // sh_entsize = 24
    // --- Elf64_Shdr 3, offset 464: .strtab ---
    0x15, 0x00, 0x00, 0x00, // sh_name = 21
    0x03, 0x00, 0x00, 0x00, // sh_type = SHT_STRTAB
    0, 0, 0, 0, 0, 0, 0, 0, // sh_flags
    0, 0, 0, 0, 0, 0, 0, 0, // sh_addr
    0xE0, 0x00, 0, 0, 0, 0, 0, 0, // sh_offset = 224
    0x06, 0x00, 0, 0, 0, 0, 0, 0, // sh_size = 6
    0, 0, 0, 0,             // sh_link
    0, 0, 0, 0,             // sh_info
    0x01, 0, 0, 0, 0, 0, 0, 0, // sh_addralign = 1
    0, 0, 0, 0, 0, 0, 0, 0, // sh_entsize
    // --- Elf64_Shdr 4, offset 528: .shstrtab ---
    0x1D, 0x00, 0x00, 0x00, // sh_name = 29
    0x03, 0x00, 0x00, 0x00, // sh_type = SHT_STRTAB
    0, 0, 0, 0, 0, 0, 0, 0, // sh_flags
    0, 0, 0, 0, 0, 0, 0, 0, // sh_addr
    0xE6, 0x00, 0, 0, 0, 0, 0, 0, // sh_offset = 230
    0x27, 0x00, 0, 0, 0, 0, 0, 0, // sh_size = 39
    0, 0, 0, 0,             // sh_link
    0, 0, 0, 0,             // sh_info
    0x01, 0, 0, 0, 0, 0, 0, 0, // sh_addralign = 1
    0, 0, 0, 0, 0, 0, 0, 0, // sh_entsize
];

/// Offset and width of a header field in ELF32 and ELF64.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    elf32: (usize, usize),
    elf64: (usize, usize),
}

const fn field(o32: usize, w32: usize, o64: usize, w64: usize) -> Field {
    Field {
        elf32: (o32, w32),
        elf64: (o64, w64),
    }
}

pub const E_TYPE: Field = field(16, 2, 16, 2);
pub const E_MACHINE: Field = field(18, 2, 18, 2);
pub const E_VERSION: Field = field(20, 4, 20, 4);
pub const E_ENTRY: Field = field(24, 4, 24, 8);
pub const E_PHOFF: Field = field(28, 4, 32, 8);
pub const E_SHOFF: Field = field(32, 4, 40, 8);
pub const E_EHSIZE: Field = field(40, 2, 52, 2);
pub const E_PHENTSIZE: Field = field(42, 2, 54, 2);
pub const E_PHNUM: Field = field(44, 2, 56, 2);
pub const E_SHENTSIZE: Field = field(46, 2, 58, 2);
pub const E_SHNUM: Field = field(48, 2, 60, 2);
pub const E_SHSTRNDX: Field = field(50, 2, 62, 2);

pub const P_TYPE: Field = field(0, 4, 0, 4);
pub const P_FLAGS: Field = field(24, 4, 4, 4);
pub const P_OFFSET: Field = field(4, 4, 8, 8);
pub const P_VADDR: Field = field(8, 4, 16, 8);
pub const P_PADDR: Field = field(12, 4, 24, 8);
pub const P_FILESZ: Field = field(16, 4, 32, 8);
pub const P_MEMSZ: Field = field(20, 4, 40, 8);
pub const P_ALIGN: Field = field(28, 4, 48, 8);

pub const SH_NAME: Field = field(0, 4, 0, 4);
pub const SH_TYPE: Field = field(4, 4, 4, 4);
pub const SH_FLAGS: Field = field(8, 4, 8, 8);
pub const SH_OFFSET: Field = field(16, 4, 24, 8);
pub const SH_SIZE: Field = field(20, 4, 32, 8);
pub const SH_LINK: Field = field(24, 4, 40, 4);
pub const SH_INFO: Field = field(28, 4, 44, 4);
pub const SH_ENTSIZE: Field = field(36, 4, 56, 8);

/// File class and byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub elf64: bool,
    pub big: bool,
}

pub const ELF32_LE: Format = Format { elf64: false, big: false };
pub const ELF32_BE: Format = Format { elf64: false, big: true };
pub const ELF64_LE: Format = Format { elf64: true, big: false };
pub const ELF64_BE: Format = Format { elf64: true, big: true };
pub const ALL_FORMATS: [Format; 4] = [ELF32_LE, ELF32_BE, ELF64_LE, ELF64_BE];

impl Format {
    pub fn header_size(self) -> usize {
        if self.elf64 { 64 } else { 52 }
    }
    pub fn phdr_size(self) -> usize {
        if self.elf64 { 56 } else { 32 }
    }
    pub fn shdr_size(self) -> usize {
        if self.elf64 { 64 } else { 40 }
    }
    pub fn sym_size(self) -> usize {
        if self.elf64 { 24 } else { 16 }
    }

    /// Writes the low bytes of `value` into `field` of the structure at `base`.
    fn put(self, bytes: &mut [u8], base: usize, field: Field, value: u64) {
        let (offset, width) = if self.elf64 { field.elf64 } else { field.elf32 };
        let mut encoded = value.to_le_bytes()[..width].to_vec();
        if self.big {
            encoded.reverse();
        }
        bytes[base + offset..base + offset + width].copy_from_slice(&encoded);
    }
}

#[derive(Clone, Copy)]
pub struct Seg {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

impl Seg {
    /// `PT_LOAD` whose 16 file bytes lie inside the ELF header.
    pub fn load(flags: u32, vaddr: u64, memsz: u64) -> Self {
        Self { kind: PT_LOAD, flags, offset: 0, vaddr, filesz: memsz.min(16), memsz }
    }

    pub fn stack(flags: u32) -> Self {
        Self { kind: PT_GNU_STACK, flags, offset: 0, vaddr: 0, filesz: 0, memsz: 0 }
    }
}

#[derive(Clone)]
pub struct Sec {
    pub name: &'static str,
    pub kind: u32,
    pub flags: u64,
    pub link: u32,
    pub entsize: u64,
    pub data: Vec<u8>,
}

impl Sec {
    pub fn new(name: &'static str, kind: u32, flags: u64, data: &[u8]) -> Self {
        Self { name, kind, flags, link: 0, entsize: 0, data: data.to_vec() }
    }
}

/// Describes a synthetic ELF file. Section 0 and `.shstrtab` (last) are added by `build`,
/// so `sections[i]` gets section index `i + 1`.
#[derive(Clone)]
pub struct Builder {
    pub format: Format,
    pub machine: u16,
    pub elf_type: u16,
    pub entry: u64,
    pub segments: Vec<Seg>,
    pub sections: Vec<Sec>,
}

impl Builder {
    pub fn new(format: Format, machine: u16, elf_type: u16) -> Self {
        Self { format, machine, elf_type, entry: 0, segments: Vec::new(), sections: Vec::new() }
    }

    /// A hosted executable whose only finding is `ELFH-007` (info).
    pub fn hardened(format: Format) -> Self {
        let mut b = Self::new(format, EM_X86_64, ET_DYN);
        b.entry = 0x1004;
        b.segments = vec![
            Seg::load(RX, 0x1000, 0x100),
            Seg::load(RW, 0x2000, 0x100),
            Seg::stack(RW),
        ];
        b.symbols(SHT_DYNSYM, &["__stack_chk_fail"]);
        b
    }

    /// Appends a symbol table naming `names` (after the reserved entry 0) and its string
    /// table. Returns the section index of the symbol table.
    pub fn symbols(&mut self, kind: u32, names: &[&str]) -> u32 {
        let index = self.sections.len() as u32 + 1;
        let size = self.format.sym_size();
        let mut strings = vec![0u8];
        let mut table = vec![0u8; size];
        for name in names {
            let mut entry = vec![0u8; size];
            // st_name is the first four bytes in both classes.
            self.format.put(&mut entry, 0, field(0, 4, 0, 4), strings.len() as u64);
            table.extend_from_slice(&entry);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        let (table_name, strings_name) = if kind == SHT_SYMTAB {
            (".symtab", ".strtab")
        } else {
            (".dynsym", ".dynstr")
        };
        let mut section = Sec::new(table_name, kind, 0, &table);
        section.link = index + 1;
        section.entsize = size as u64;
        self.sections.push(section);
        self.sections.push(Sec::new(strings_name, SHT_STRTAB, 0, &strings));
        index
    }

    pub fn build(&self) -> Image {
        let f = self.format;
        let phoff = f.header_size();
        let mut bytes = vec![0u8; phoff + self.segments.len() * f.phdr_size()];

        let mut sections = self.sections.clone();
        sections.push(Sec::new(".shstrtab", SHT_STRTAB, 0, &[]));
        let mut names = vec![0u8];
        let mut name_offsets = Vec::new();
        for section in &sections {
            name_offsets.push(names.len() as u64);
            names.extend_from_slice(section.name.as_bytes());
            names.push(0);
        }
        if let Some(last) = sections.last_mut() {
            last.data = names;
        }

        let mut data_offsets = Vec::new();
        for section in &sections {
            data_offsets.push(bytes.len() as u64);
            if section.kind != SHT_NOBITS {
                bytes.extend_from_slice(&section.data);
            }
        }

        let shoff = bytes.len();
        let shnum = sections.len() + 1;
        bytes.resize(shoff + shnum * f.shdr_size(), 0);

        bytes[..7].copy_from_slice(&[
            0x7F,
            b'E',
            b'L',
            b'F',
            if f.elf64 { 2 } else { 1 },
            if f.big { 2 } else { 1 },
            1,
        ]);
        let mut image = Image { bytes, format: f, phoff, shoff, shnum };
        image.set_header(E_TYPE, u64::from(self.elf_type));
        image.set_header(E_MACHINE, u64::from(self.machine));
        image.set_header(E_VERSION, 1);
        image.set_header(E_ENTRY, self.entry);
        image.set_header(E_PHOFF, if self.segments.is_empty() { 0 } else { phoff as u64 });
        image.set_header(E_SHOFF, shoff as u64);
        image.set_header(E_EHSIZE, f.header_size() as u64);
        image.set_header(E_PHENTSIZE, f.phdr_size() as u64);
        image.set_header(E_PHNUM, self.segments.len() as u64);
        image.set_header(E_SHENTSIZE, f.shdr_size() as u64);
        image.set_header(E_SHNUM, shnum as u64);
        image.set_header(E_SHSTRNDX, shnum as u64 - 1);

        for (i, segment) in self.segments.iter().enumerate() {
            image.set_segment(i, P_TYPE, u64::from(segment.kind));
            image.set_segment(i, P_FLAGS, u64::from(segment.flags));
            image.set_segment(i, P_OFFSET, segment.offset);
            image.set_segment(i, P_VADDR, segment.vaddr);
            image.set_segment(i, P_PADDR, segment.vaddr);
            image.set_segment(i, P_FILESZ, segment.filesz);
            image.set_segment(i, P_MEMSZ, segment.memsz);
            image.set_segment(i, P_ALIGN, 4);
        }
        for (i, section) in sections.iter().enumerate() {
            image.set_section(i + 1, SH_NAME, name_offsets[i]);
            image.set_section(i + 1, SH_TYPE, u64::from(section.kind));
            image.set_section(i + 1, SH_FLAGS, section.flags);
            image.set_section(i + 1, SH_OFFSET, data_offsets[i]);
            image.set_section(i + 1, SH_SIZE, section.data.len() as u64);
            image.set_section(i + 1, SH_LINK, u64::from(section.link));
            image.set_section(i + 1, SH_ENTSIZE, section.entsize);
        }
        image
    }
}

/// A built file whose header fields can be patched.
#[derive(Clone)]
pub struct Image {
    pub bytes: Vec<u8>,
    pub format: Format,
    pub phoff: usize,
    pub shoff: usize,
    /// Number of section headers, including section 0 and `.shstrtab`.
    pub shnum: usize,
}

impl Image {
    pub fn set_header(&mut self, field: Field, value: u64) {
        self.format.put(&mut self.bytes, 0, field, value);
    }

    pub fn set_segment(&mut self, index: usize, field: Field, value: u64) {
        let base = self.phoff + index * self.format.phdr_size();
        self.format.put(&mut self.bytes, base, field, value);
    }

    pub fn set_section(&mut self, index: usize, field: Field, value: u64) {
        let base = self.shoff + index * self.format.shdr_size();
        self.format.put(&mut self.bytes, base, field, value);
    }

    pub fn analyze(&self) -> Analysis {
        analyze_bytes(&self.bytes)
    }

    pub fn codes(&self) -> Vec<&'static str> {
        codes(&self.analyze())
    }
}

/// Parses and analyses with default limits and policy.
pub fn analyze_bytes(bytes: &[u8]) -> Analysis {
    let elf = parse(bytes, Limits::DEFAULT).expect("ELF header decodes");
    analyze(&elf, &Policy::DEFAULT)
}

/// Codes of all findings, sorted.
pub fn codes(analysis: &Analysis) -> Vec<&'static str> {
    let mut codes: Vec<_> = analysis.findings().map(|f| f.code()).collect();
    codes.sort_unstable();
    codes
}
