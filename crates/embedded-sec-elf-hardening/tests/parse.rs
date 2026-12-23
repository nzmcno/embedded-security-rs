//! Header decoding, table location, extended numbering and accessors.

mod common;

use common::*;
use embedded_sec_elf_hardening::{
    parse, parse_header, Class, ElfType, Endian, Error, FindingKind, HeaderTable, Limits, Machine,
    NameTableStatus, OsAbi, SegmentType, TableStatus,
};

#[test]
fn decodes_the_handwritten_xtensa_header() {
    assert_eq!(XTENSA32.len(), 124);
    let h = parse_header(XTENSA32).unwrap();
    assert_eq!((h.class, h.endian), (Class::Elf32, Endian::Little));
    assert_eq!((h.ident_version, h.os_abi, h.abi_version), (1, OsAbi::SystemV, 0));
    assert_eq!((h.elf_type, h.machine), (ElfType::Executable, Machine::Xtensa));
    assert_eq!((h.version, h.entry, h.flags), (1, 0x4008_0004, 0x300));
    assert_eq!((h.phoff, h.phentsize, h.phnum), (52, 32, 2));
    assert_eq!((h.shoff, h.shentsize, h.shnum, h.shstrndx), (0, 40, 0, 0));
    assert_eq!(h.ehsize, 52);
}

#[test]
fn decodes_the_handwritten_x86_64_header() {
    assert_eq!(X86_64.len(), 592);
    let h = parse_header(X86_64).unwrap();
    assert_eq!((h.class, h.endian), (Class::Elf64, Endian::Little));
    assert_eq!((h.elf_type, h.machine), (ElfType::SharedObject, Machine::X86_64));
    assert_eq!((h.entry, h.flags, h.ehsize), (0x1040, 0, 64));
    assert_eq!((h.phoff, h.phentsize, h.phnum), (64, 56, 2));
    assert_eq!((h.shoff, h.shentsize, h.shnum, h.shstrndx), (272, 64, 5, 4));
}

#[test]
fn iterates_segments() {
    let elf = parse(XTENSA32, Limits::DEFAULT).unwrap();
    let segments: Vec<_> = elf.segments().collect();
    assert_eq!(segments.len(), 2);
    assert_eq!((segments[0].index, segments[0].kind), (0, SegmentType::Load));
    assert_eq!((segments[0].offset, segments[0].vaddr), (116, 0x4008_0000));
    assert_eq!((segments[0].filesz, segments[0].memsz), (8, 8));
    assert!(segments[0].flags.executable() && !segments[0].flags.writable());
    assert_eq!((segments[1].index, segments[1].vaddr), (1, 0x3FFB_0000));
    assert_eq!((segments[1].filesz, segments[1].memsz), (0, 256));
    assert_eq!(elf.sections().count(), 0);
    assert_eq!(elf.section_headers().status, TableStatus::Absent);
}

#[test]
fn reads_section_names_and_data() {
    let elf = parse(X86_64, Limits::DEFAULT).unwrap();
    assert_eq!(elf.section_names(), NameTableStatus::Valid);
    let names: Vec<_> = elf.sections().map(|s| elf.section_name(&s)).collect();
    let expected: [&[u8]; 5] = [b"", b".debug_info", b".symtab", b".strtab", b".shstrtab"];
    assert_eq!(names, expected.map(Some));

    let debug = elf.section(1).unwrap();
    assert_eq!(elf.section_data(&debug), Some(&[0xDD, 0xDD, 0xDD][..]));
    let null = elf.section(0).unwrap();
    assert_eq!(elf.section_data(&null), None);
    assert_eq!(elf.section(5), None);
    assert_eq!(elf.section(u32::MAX), None);
}

#[test]
fn debug_output_omits_file_contents() {
    let elf = parse(XTENSA32, Limits::DEFAULT).unwrap();
    // The contents are 0xAA = 170 filler bytes.
    assert!(!format!("{elf:?}").contains("170, 170"));
    assert!(!format!("{:?}", elf.segments()).contains("170, 170"));
}

#[test]
fn rejects_undecodable_headers() {
    assert_eq!(
        parse(&[], Limits::DEFAULT).unwrap_err(),
        Error::Truncated { needed: 16, available: 0 }
    );
    let mut bytes = XTENSA32.to_vec();
    bytes[0] = 0;
    assert_eq!(parse(&bytes, Limits::DEFAULT).unwrap_err(), Error::BadMagic);
    let mut bytes = XTENSA32.to_vec();
    bytes[4] = 3;
    assert_eq!(parse(&bytes, Limits::DEFAULT).unwrap_err(), Error::InvalidClass(3));
    let mut bytes = XTENSA32.to_vec();
    bytes[5] = 0;
    assert_eq!(parse(&bytes, Limits::DEFAULT).unwrap_err(), Error::InvalidEncoding(0));
}

#[test]
fn xtensa_fixture_truncated_at_every_length() {
    for n in 0..XTENSA32.len() {
        let bytes = &XTENSA32[..n];
        if n < 52 {
            let needed = if n < 16 { 16 } else { 52 };
            assert_eq!(
                parse(bytes, Limits::DEFAULT).unwrap_err(),
                Error::Truncated { needed, available: n }
            );
            continue;
        }
        let elf = parse(bytes, Limits::DEFAULT).unwrap();
        let table = elf.program_headers();
        assert_eq!(table.in_file, (n as u64 - 52) / 32);
        assert_eq!(elf.segments().count() as u64, table.in_file);
        let codes = codes(&analyze_bytes(bytes));
        if n < 116 {
            // The second program header ends at 116.
            assert_eq!(table.status, TableStatus::BeyondFile);
            assert!(codes.contains(&"ELFH-015"));
        } else {
            // Both headers are present, but the contents of segment 0 end at 124.
            assert_eq!(table.status, TableStatus::Complete);
            assert_eq!(codes, ["ELFH-004", "ELFH-009", "ELFH-012"]);
        }
    }
}

#[test]
fn x86_64_fixture_truncated_at_every_length() {
    for n in 0..X86_64.len() {
        let bytes = &X86_64[..n];
        if n < 64 {
            let needed = if n < 16 { 16 } else { 64 };
            assert_eq!(
                parse(bytes, Limits::DEFAULT).unwrap_err(),
                Error::Truncated { needed, available: n }
            );
            continue;
        }
        let elf = parse(bytes, Limits::DEFAULT).unwrap();
        // Program headers occupy 64..176, section headers 272..592.
        assert_eq!(elf.program_headers().in_file, ((n as u64 - 64) / 56).min(2));
        assert_eq!(elf.section_headers().in_file, (n as u64).saturating_sub(272) / 64);
        assert_eq!(elf.section_headers().status, TableStatus::BeyondFile);
        // `.shstrtab` is the last section, so it is lost with the first missing byte.
        assert_eq!(elf.section_names(), NameTableStatus::IndexOutOfRange);
        let codes = codes(&analyze_bytes(bytes));
        assert!(codes.contains(&"ELFH-015") && codes.contains(&"ELFH-019"));
        // Segment 0 covers the whole file; its header is complete from 120 bytes on.
        assert_eq!(codes.contains(&"ELFH-012"), n >= 120);
    }
}

#[test]
fn all_formats_decode_alike() {
    let reference: Vec<_> = Builder::hardened(ELF32_LE)
        .build()
        .analyze()
        .findings()
        .copied()
        .collect();
    for format in ALL_FORMATS {
        let image = Builder::hardened(format).build();
        let analysis = image.analyze();
        let findings: Vec<_> = analysis.findings().copied().collect();
        assert_eq!(findings, reference, "{format:?}");
        let summary = analysis.summary();
        assert_eq!(summary.class == Class::Elf64, format.elf64);
        assert_eq!(summary.endian == Endian::Big, format.big);
        assert_eq!((summary.machine, summary.entry), (Machine::X86_64, 0x1004));
        assert_eq!(summary.program_headers.declared, 3);
        assert_eq!(summary.section_headers.declared, image.shnum as u64);
    }
}

#[test]
fn extended_section_count() {
    for format in ALL_FORMATS {
        let mut image = Builder::hardened(format).build();
        image.set_header(E_SHNUM, 0);
        image.set_section(0, SH_SIZE, image.shnum as u64);
        let elf = parse(&image.bytes, Limits::DEFAULT).unwrap();
        assert_eq!(elf.section_headers().status, TableStatus::Complete);
        assert_eq!(elf.section_headers().declared, image.shnum as u64);
        assert_eq!(image.codes(), ["ELFH-007"]);
    }
}

#[test]
fn extended_name_index() {
    for format in ALL_FORMATS {
        let mut image = Builder::hardened(format).build();
        image.set_header(E_SHSTRNDX, 0xFFFF);
        image.set_section(0, SH_LINK, image.shnum as u64 - 1);
        let elf = parse(&image.bytes, Limits::DEFAULT).unwrap();
        assert_eq!(elf.section_names(), NameTableStatus::Valid);
        assert_eq!(image.codes(), ["ELFH-007"]);

        image.set_section(0, SH_LINK, 0);
        assert_eq!(image.codes(), ["ELFH-007", "ELFH-019"]);
        assert_eq!(
            image.analyze().summary().section_names,
            NameTableStatus::IndexUnavailable
        );
    }
}

#[test]
fn extended_program_header_count() {
    for format in ALL_FORMATS {
        let mut image = Builder::hardened(format).build();
        image.set_header(E_PHNUM, 0xFFFF);
        image.set_section(0, SH_INFO, 3);
        let elf = parse(&image.bytes, Limits::DEFAULT).unwrap();
        assert_eq!(elf.program_headers().status, TableStatus::Complete);
        assert_eq!(elf.segments().count(), 3);
        assert_eq!(image.codes(), ["ELFH-007"]);

        // sh_info == 0 supplies no count.
        image.set_section(0, SH_INFO, 0);
        assert_eq!(image.codes(), ["ELFH-007", "ELFH-017"]);
    }
}

#[test]
fn extended_numbering_without_usable_section_zero() {
    // Section 0 must be SHT_NULL.
    let mut image = Builder::hardened(ELF64_LE).build();
    image.set_header(E_SHNUM, 0);
    image.set_section(0, SH_SIZE, image.shnum as u64);
    image.set_section(0, SH_TYPE, 1);
    let analysis = image.analyze();
    assert_eq!(
        analysis.finding("ELFH-017").map(|f| f.kind),
        Some(FindingKind::HeaderCountUnavailable { table: HeaderTable::Section })
    );
    assert_eq!(codes(&analysis), ["ELFH-009", "ELFH-017", "ELFH-019"]);

    // PN_XNUM without any section header table.
    let mut image = Builder::hardened(ELF32_LE).build();
    image.set_header(E_PHNUM, 0xFFFF);
    image.set_header(E_SHOFF, 0);
    image.set_header(E_SHNUM, 0);
    image.set_header(E_SHSTRNDX, 0);
    let analysis = image.analyze();
    assert_eq!(
        analysis.finding("ELFH-017").map(|f| f.kind),
        Some(FindingKind::HeaderCountUnavailable { table: HeaderTable::Program })
    );
    assert_eq!(codes(&analysis), ["ELFH-009", "ELFH-017"]);
}

#[test]
fn zero_section_count_everywhere_does_not_hide_the_table() {
    // e_shoff still declares a table, so its sections must not be called absent.
    let mut image = Builder::hardened(ELF64_LE).build();
    image.set_header(E_SHNUM, 0); // section 0 sh_size stays 0
    let analysis = image.analyze();
    assert_eq!(
        analysis.summary().section_headers.status,
        TableStatus::CountUnavailable
    );
    assert_eq!(analysis.summary().debug_sections, None);
    assert_eq!(codes(&analysis), ["ELFH-009", "ELFH-017", "ELFH-019"]);

    // Without an offset there is no table.
    image.set_header(E_SHOFF, 0);
    let analysis = image.analyze();
    assert_eq!(analysis.summary().section_headers.status, TableStatus::Absent);
    assert_eq!(analysis.summary().section_names, NameTableStatus::Absent);
    assert_eq!(analysis.summary().debug_sections, Some(0));
    assert_eq!(codes(&analysis), ["ELFH-009"]);
}

#[test]
fn huge_extended_count_is_clamped_to_the_file() {
    let mut image = Builder::hardened(ELF64_LE).build();
    image.set_header(E_SHNUM, 0);
    image.set_section(0, SH_SIZE, u64::MAX);
    let analysis = image.analyze();
    let table = analysis.summary().section_headers;
    assert_eq!(table.status, TableStatus::BeyondFile);
    assert_eq!((table.declared, table.in_file), (u64::MAX, image.shnum as u64));
    assert_eq!(codes(&analysis), ["ELFH-007", "ELFH-015"]);
}

#[test]
fn unusable_name_tables() {
    let base = Builder::hardened(ELF32_LE).build();
    let last = base.shnum - 1;

    let status = |image: &Image| image.analyze().summary().section_names;

    let mut image = base.clone();
    image.set_header(E_SHSTRNDX, base.shnum as u64); // one past the last section
    assert_eq!(status(&image), NameTableStatus::IndexOutOfRange);
    assert_eq!(image.codes(), ["ELFH-007", "ELFH-019"]);
    assert_eq!(image.analyze().summary().debug_sections, None);

    let mut image = base.clone();
    image.set_header(E_SHSTRNDX, 0xFF00); // SHN_LORESERVE
    assert_eq!(status(&image), NameTableStatus::IndexOutOfRange);

    let mut image = base.clone();
    image.set_header(E_SHSTRNDX, 1); // .dynsym
    assert_eq!(status(&image), NameTableStatus::WrongType);

    let mut image = base.clone();
    image.set_section(last, SH_FLAGS, SHF_COMPRESSED);
    assert_eq!(status(&image), NameTableStatus::Compressed);

    let mut image = base.clone();
    image.set_section(last, SH_OFFSET, base.bytes.len() as u64);
    assert_eq!(status(&image), NameTableStatus::BeyondFile);
    assert_eq!(image.codes(), ["ELFH-007", "ELFH-013", "ELFH-019"]);

    // SHN_UNDEF is legitimate, but debug sections stay unknown.
    let mut image = base.clone();
    image.set_header(E_SHSTRNDX, 0);
    assert_eq!(status(&image), NameTableStatus::Absent);
    assert_eq!(image.codes(), ["ELFH-007", "ELFH-022"]);
    assert_eq!(image.analyze().summary().debug_sections, None);
}

#[test]
fn error_display_and_source() {
    let error: &dyn std::error::Error = &Error::BadMagic;
    assert_eq!(error.to_string(), "not an ELF file (bad magic)");
    assert!(error.source().is_none());
}
