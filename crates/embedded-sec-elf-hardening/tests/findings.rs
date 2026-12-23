//! Every finding, triggered and not triggered.

mod common;

use common::*;
use embedded_sec_elf_hardening::{
    analyze, parse, Analysis, Environment, FindingKind, HeaderTable, Limits, Policy, ScanOutcome,
    Severity, StackProtector,
};

fn kind(analysis: &Analysis, code: &str) -> Option<FindingKind> {
    analysis.finding(code).map(|f| f.kind)
}

fn severity(analysis: &Analysis, code: &str) -> Option<Severity> {
    analysis.finding(code).map(|f| f.severity)
}

fn analyze_with(image: &Image, limits: Limits, policy: Policy) -> Analysis {
    let elf = parse(&image.bytes, limits).unwrap();
    analyze(&elf, &policy)
}

/// The segments of [`Builder::hardened`] without its symbol table.
fn without_symbols(format: Format) -> Builder {
    let mut builder = Builder::hardened(format);
    builder.sections.clear();
    builder
}

#[test]
fn hardened_baseline() {
    for format in ALL_FORMATS {
        let analysis = Builder::hardened(format).build().analyze();
        assert_eq!(codes(&analysis), ["ELFH-007"]);
        assert_eq!(analysis.highest_severity(), Some(Severity::Info));
        let summary = analysis.summary();
        assert_eq!(summary.environment, Environment::Hosted);
        assert_eq!((summary.load_segments, summary.executable_segments), (2, 1));
        assert_eq!(summary.executable_stack, Some(false));
        assert_eq!((summary.debug_sections, summary.symbol_tables), (Some(0), 0));
        assert_eq!(
            summary.stack_protector,
            StackProtector::Present { guard: false, fail: true }
        );
    }
}

#[test]
fn xtensa_fixture_has_informational_findings_only() {
    let analysis = analyze_bytes(XTENSA32);
    assert_eq!(codes(&analysis), ["ELFH-004", "ELFH-009"]);
    assert_eq!(analysis.highest_severity(), Some(Severity::Info));
    let summary = analysis.summary();
    assert_eq!(summary.environment, Environment::BareMetal);
    assert_eq!((summary.load_segments, summary.executable_segments), (2, 1));
    assert_eq!(summary.executable_stack, None);
    assert_eq!(summary.debug_sections, Some(0));
    assert_eq!(
        summary.stack_protector,
        StackProtector::Undetermined(ScanOutcome::NoSymbolTable)
    );
}

#[test]
fn x86_64_fixture() {
    let analysis = analyze_bytes(X86_64);
    assert_eq!(
        codes(&analysis),
        ["ELFH-001", "ELFH-003", "ELFH-005", "ELFH-006", "ELFH-008"]
    );
    assert_eq!(analysis.highest_severity(), Some(Severity::High));
    assert_eq!(
        kind(&analysis, "ELFH-001"),
        Some(FindingKind::WritableExecutableSegments { first: 0, count: 1 })
    );
    assert_eq!(
        kind(&analysis, "ELFH-003"),
        Some(FindingKind::ExecutableStack { index: 1 })
    );
    assert_eq!(
        kind(&analysis, "ELFH-005"),
        Some(FindingKind::DebugSections { first: 1, count: 1 })
    );
    assert_eq!(
        kind(&analysis, "ELFH-006"),
        Some(FindingKind::SymbolTablePresent { first: 2, count: 1 })
    );
    assert_eq!(analysis.summary().symbols_examined, 2);
    assert_eq!(analysis.summary().stack_protector, StackProtector::Absent);
}

#[test]
fn elfh_001_writable_executable_segments() {
    let mut builder = Builder::hardened(ELF64_LE);
    builder.segments[1].flags = RWX;
    let image = builder.build();
    let analysis = image.analyze();
    assert_eq!(codes(&analysis), ["ELFH-001", "ELFH-007"]);
    assert_eq!(
        kind(&analysis, "ELFH-001"),
        Some(FindingKind::WritableExecutableSegments { first: 1, count: 1 })
    );
    assert_eq!(severity(&analysis, "ELFH-001"), Some(Severity::High));

    let policy = Policy::DEFAULT.with_environment(Environment::BareMetal);
    let analysis = analyze_with(&image, Limits::DEFAULT, policy);
    assert_eq!(severity(&analysis, "ELFH-001"), Some(Severity::Low));

    // PT_NULL entries are unused; their flags mean nothing.
    builder.segments[1].kind = PT_NULL;
    assert_eq!(builder.build().codes(), ["ELFH-007"]);
}

#[test]
fn elfh_002_writable_executable_sections_without_segments() {
    let mut builder = Builder::new(ELF32_LE, EM_RISCV, ET_REL);
    let flags = SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR;
    builder.sections.push(Sec::new(".text", SHT_PROGBITS, flags, &[0; 4]));
    let analysis = builder.build().analyze();
    assert_eq!(codes(&analysis), ["ELFH-002", "ELFH-009"]);
    assert_eq!(
        kind(&analysis, "ELFH-002"),
        Some(FindingKind::WritableExecutableSections { first: 1, count: 1 })
    );
    assert_eq!(severity(&analysis, "ELFH-002"), Some(Severity::Low));

    builder.sections[0].flags = SHF_ALLOC | SHF_EXECINSTR;
    assert_eq!(builder.build().codes(), ["ELFH-009"]);

    // With segments, the segment permissions decide.
    let mut builder = Builder::hardened(ELF32_LE);
    builder.sections.push(Sec::new(".text", SHT_PROGBITS, flags, &[0; 4]));
    assert_eq!(builder.build().codes(), ["ELFH-007"]);
}

#[test]
fn elfh_003_executable_stack() {
    let mut builder = Builder::hardened(ELF64_LE);
    builder.segments[2].flags = RWX;
    let analysis = builder.build().analyze();
    assert_eq!(codes(&analysis), ["ELFH-003", "ELFH-007"]);
    assert_eq!(
        kind(&analysis, "ELFH-003"),
        Some(FindingKind::ExecutableStack { index: 2 })
    );
    assert_eq!(severity(&analysis, "ELFH-003"), Some(Severity::High));
    assert_eq!(analysis.summary().executable_stack, Some(true));

    for machine in [EM_XTENSA, EM_RISCV] {
        builder.machine = machine;
        let analysis = builder.build().analyze();
        assert_eq!(severity(&analysis, "ELFH-003"), Some(Severity::Info));
    }
}

#[test]
fn elfh_004_missing_stack_segment() {
    let mut builder = Builder::hardened(ELF32_LE);
    builder.segments.truncate(2);
    let analysis = builder.build().analyze();
    assert_eq!(codes(&analysis), ["ELFH-004", "ELFH-007"]);
    assert_eq!(severity(&analysis, "ELFH-004"), Some(Severity::Medium));

    for machine in [EM_XTENSA, EM_RISCV] {
        builder.machine = machine;
        let image = builder.build();
        assert_eq!(severity(&image.analyze(), "ELFH-004"), Some(Severity::Info));
        // A RISC-V Linux binary needs the explicit environment.
        let policy = Policy::DEFAULT.with_environment(Environment::Hosted);
        let analysis = analyze_with(&image, Limits::DEFAULT, policy);
        assert_eq!(severity(&analysis, "ELFH-004"), Some(Severity::Medium));
    }

    builder.elf_type = 4; // ET_CORE is not loaded
    assert_eq!(builder.build().codes(), ["ELFH-007"]);
}

#[test]
fn elfh_005_debug_sections() {
    let mut builder = Builder::hardened(ELF64_BE);
    // Sections 1 and 2 are .dynsym and .dynstr.
    builder.sections.push(Sec::new(".debugger", SHT_PROGBITS, 0, &[1]));
    assert_eq!(builder.build().codes(), ["ELFH-007"]);
    builder.sections.push(Sec::new(".debug_line", SHT_PROGBITS, 0, &[1]));
    builder.sections.push(Sec::new(".zdebug_info", SHT_PROGBITS, 0, &[1]));
    let analysis = builder.build().analyze();
    assert_eq!(codes(&analysis), ["ELFH-005", "ELFH-007"]);
    assert_eq!(
        kind(&analysis, "ELFH-005"),
        Some(FindingKind::DebugSections { first: 4, count: 2 })
    );
    assert_eq!(analysis.summary().debug_sections, Some(2));
}

#[test]
fn elfh_006_and_008_symbol_table_without_stack_protector() {
    for format in ALL_FORMATS {
        let mut builder = without_symbols(format);
        // Only exact names count.
        builder.symbols(
            SHT_SYMTAB,
            &["main", "__stack_chk_fail_local", "x__stack_chk_guard", "__stack_chk"],
        );
        let analysis = builder.build().analyze();
        assert_eq!(codes(&analysis), ["ELFH-006", "ELFH-008"]);
        assert_eq!(
            kind(&analysis, "ELFH-006"),
            Some(FindingKind::SymbolTablePresent { first: 1, count: 1 })
        );
        assert_eq!(analysis.summary().symbols_examined, 5);
    }
}

#[test]
fn elfh_007_stack_protector_symbols() {
    let cases: [(&[&str], bool, bool); 3] = [
        (&["__stack_chk_guard"], true, false),
        (&["main", "__stack_chk_fail"], false, true),
        (&["__stack_chk_fail", "__stack_chk_guard", "main"], true, true),
    ];
    for format in ALL_FORMATS {
        for (names, guard, fail) in cases {
            let mut builder = without_symbols(format);
            builder.symbols(SHT_SYMTAB, names);
            let analysis = builder.build().analyze();
            assert_eq!(codes(&analysis), ["ELFH-006", "ELFH-007"]);
            assert_eq!(
                kind(&analysis, "ELFH-007"),
                Some(FindingKind::StackProtectorPresent { guard, fail })
            );
        }
    }
}

#[test]
fn elfh_009_reasons() {
    let reason = |image: &Image| match kind(&image.analyze(), "ELFH-009") {
        Some(FindingKind::StackProtectorUndetermined { reason }) => Some(reason),
        _ => None,
    };

    let builder = without_symbols(ELF32_LE);
    assert_eq!(reason(&builder.build()), Some(ScanOutcome::NoSymbolTable));

    // A symbol table holding only the reserved entry proves nothing.
    let mut builder = without_symbols(ELF32_LE);
    builder.symbols(SHT_SYMTAB, &[]);
    assert_eq!(reason(&builder.build()), Some(ScanOutcome::NoSymbolTable));

    let mut builder = without_symbols(ELF32_LE);
    builder.symbols(SHT_DYNSYM, &["puts"]);
    assert_eq!(reason(&builder.build()), Some(ScanOutcome::DynamicOnly));

    let mut builder = without_symbols(ELF32_LE);
    builder.symbols(SHT_SYMTAB, &["main"]);
    let base = builder.build();
    assert_eq!(reason(&base), None); // ELFH-008 instead

    let patches = [
        (1, SH_ENTSIZE, 0),
        (1, SH_ENTSIZE, 15), // Elf32_Sym has 16 bytes
        (1, SH_ENTSIZE, 17),
        (1, SH_ENTSIZE, 32), // would step over "main"
        (1, SH_SIZE, 31),    // "main" is cut off
        (1, SH_FLAGS, SHF_COMPRESSED),
        (1, SH_LINK, 0),
        (1, SH_LINK, 1), // not a string table
        (1, SH_LINK, 0xFFFF_FFFF),
        (1, SH_SIZE, 0xFFFF_FFFF),
        (2, SH_FLAGS, SHF_COMPRESSED),
        (2, SH_OFFSET, 0xFFFF_FFFF),
        // The string table is "\0main\0"; "main" is outside it or cut off.
        (2, SH_SIZE, 0),
        (2, SH_SIZE, 1),
        (2, SH_SIZE, 5),
    ];
    for (index, field, value) in patches {
        let mut image = base.clone();
        image.set_section(index, field, value);
        assert_eq!(reason(&image), Some(ScanOutcome::Unreadable));
    }
}

#[test]
fn symbol_budget_boundaries() {
    let mut builder = without_symbols(ELF64_LE);
    // Entries: reserved, a, b, __stack_chk_fail.
    builder.symbols(SHT_SYMTAB, &["a", "b", "__stack_chk_fail"]);
    let image = builder.build();
    for (max, examined, found) in [(0, 0, false), (3, 3, false), (4, 4, true), (5, 4, true)] {
        let policy = Policy::DEFAULT.with_max_symbols(max);
        let summary = *analyze_with(&image, Limits::DEFAULT, policy).summary();
        assert_eq!(summary.symbols_examined, examined);
        let expected = if found {
            StackProtector::Present { guard: false, fail: true }
        } else {
            StackProtector::Undetermined(ScanOutcome::BudgetExhausted)
        };
        assert_eq!(summary.stack_protector, expected);
    }
}

#[test]
fn symbol_budget_is_shared_by_headers_pointing_at_the_same_table() {
    let mut builder = without_symbols(ELF32_LE);
    let names = ["filler"; 100];
    builder.symbols(SHT_SYMTAB, &names); // sections 1 and 2, 101 entries
    for _ in 0..50 {
        builder.sections.push(Sec::new(".symtab", SHT_SYMTAB, 0, &[]));
    }
    let mut image = builder.build();
    let first = parse(&image.bytes, Limits::DEFAULT).unwrap().section(1).unwrap();
    for index in 3..53 {
        image.set_section(index, SH_OFFSET, first.offset);
        image.set_section(index, SH_SIZE, first.size);
        image.set_section(index, SH_ENTSIZE, first.entsize);
        image.set_section(index, SH_LINK, 2);
    }
    // Unlimited work would be 51 * 101 = 5151 entries.
    let analysis = image.analyze();
    assert_eq!(analysis.summary().symbols_examined, 5151);
    assert_eq!(analysis.summary().symbol_tables, 51);
    let policy = Policy::DEFAULT.with_max_symbols(500);
    let analysis = analyze_with(&image, Limits::DEFAULT, policy);
    assert_eq!(analysis.summary().symbols_examined, 500);
    assert_eq!(codes(&analysis), ["ELFH-006", "ELFH-009"]);
}

#[test]
fn find_symbols_reports_each_name() {
    let mut builder = without_symbols(ELF32_BE);
    builder.symbols(SHT_SYMTAB, &["app_main", "vTaskDelay"]);
    let image = builder.build();
    let elf = parse(&image.bytes, Limits::DEFAULT).unwrap();
    let names: [&[u8]; 3] = [b"vTaskDelay", b"missing", b"app_main"];
    let search = elf.find_symbols(&names, 1000);
    assert_eq!(search.found, [true, false, true]);
    assert_eq!((search.examined, search.outcome), (3, ScanOutcome::Complete));
    // Stops as soon as everything was found.
    let names: [&[u8]; 1] = [b"app_main"];
    let search = elf.find_symbols(&names, 1000);
    assert_eq!((search.found, search.examined), ([true], 2));
}

#[test]
fn elfh_010_overlapping_segments() {
    // Segment 0 covers 0x1000..0x1100.
    for (vaddr, memsz, overlaps) in [
        (0x1100, 0x10, false),
        (0x10FF, 0x10, true),
        (0x0FF0, 0x10, false),
        (0x0FF0, 0x11, true),
        (0x1080, 0, false),
    ] {
        let mut builder = Builder::hardened(ELF64_LE);
        builder.segments[1] = Seg::load(RW, vaddr, memsz);
        let analysis = builder.build().analyze();
        let expected = overlaps.then_some(FindingKind::OverlappingSegments {
            first: 0,
            second: 1,
            count: 1,
        });
        assert_eq!(kind(&analysis, "ELFH-010"), expected, "{vaddr:#x} {memsz:#x}");
    }

    // Three segments at the same address form three pairs.
    let mut builder = Builder::hardened(ELF32_LE);
    builder.segments[1] = Seg::load(R, 0x1000, 0x100);
    builder.segments.push(Seg::load(R, 0x1000, 0x100));
    let analysis = builder.build().analyze();
    assert_eq!(
        kind(&analysis, "ELFH-010"),
        Some(FindingKind::OverlappingSegments { first: 0, second: 1, count: 3 })
    );

    // Only PT_LOAD segments are compared.
    let mut builder = Builder::hardened(ELF32_LE);
    builder.segments[1] = Seg { kind: PT_NOTE, ..Seg::load(R, 0x1000, 0x100) };
    assert_eq!(builder.build().codes(), ["ELFH-007"]);
}

#[test]
fn elfh_021_overlap_budget() {
    // Headers: load, load, stack. Inner loop visits: 2 + 1 = 3.
    let image = Builder::hardened(ELF64_LE).build();
    let run = |max| {
        let policy = Policy::DEFAULT.with_max_overlap_steps(max);
        codes(&analyze_with(&image, Limits::DEFAULT, policy))
    };
    assert_eq!(run(3), ["ELFH-007"]);
    assert_eq!(run(2), ["ELFH-007", "ELFH-021"]);
    assert_eq!(run(0), ["ELFH-007", "ELFH-021"]);
}

#[test]
fn elfh_011_entry_point() {
    for (entry, outside) in [
        (0, false), // no entry point
        (0x0FFF, true),
        (0x1000, false),
        (0x10FF, false),
        (0x1100, true),
        (0x2004, true), // inside the writable, non-executable segment
    ] {
        let mut builder = Builder::hardened(ELF32_BE);
        builder.entry = entry;
        let analysis = builder.build().analyze();
        let expected = outside.then_some(FindingKind::EntryOutsideExecutable { entry });
        assert_eq!(kind(&analysis, "ELFH-011"), expected, "{entry:#x}");
    }

    // No program header table at all: nothing can contain the entry point.
    let mut builder = Builder::new(ELF32_LE, EM_XTENSA, ET_EXEC);
    builder.entry = 0x4008_0004;
    assert_eq!(builder.build().codes(), ["ELFH-009", "ELFH-011"]);
    builder.elf_type = ET_REL;
    assert_eq!(builder.build().codes(), ["ELFH-009"]);
}

#[test]
fn elfh_012_segments_beyond_file() {
    for format in ALL_FORMATS {
        let base = Builder::hardened(format).build();
        let len = base.bytes.len() as u64;
        // Segment 1 has 16 file bytes.
        for (offset, beyond) in [(len - 16, false), (len - 15, true), (u64::MAX, true)] {
            let mut image = base.clone();
            image.set_segment(1, P_OFFSET, offset);
            let expected = beyond.then_some(FindingKind::SegmentsBeyondFile { first: 1, count: 1 });
            assert_eq!(kind(&image.analyze(), "ELFH-012"), expected);
        }
        // No file bytes: the offset is irrelevant.
        let mut image = base.clone();
        image.set_segment(1, P_OFFSET, u64::MAX);
        image.set_segment(1, P_FILESZ, 0);
        assert_eq!(image.codes(), ["ELFH-007"]);
    }
}

#[test]
fn elfh_013_sections_beyond_file() {
    for format in ALL_FORMATS {
        let mut builder = Builder::hardened(format);
        builder.sections.push(Sec::new(".rodata", SHT_PROGBITS, SHF_ALLOC, &[0; 8]));
        builder.sections.push(Sec::new(".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, &[]));
        let base = builder.build();
        let len = base.bytes.len() as u64;
        for (offset, beyond) in [(len - 8, false), (len - 7, true), (u64::MAX, true)] {
            let mut image = base.clone();
            image.set_section(3, SH_OFFSET, offset);
            let expected = beyond.then_some(FindingKind::SectionsBeyondFile { first: 3, count: 1 });
            assert_eq!(kind(&image.analyze(), "ELFH-013"), expected);
        }
        // SHT_NOBITS occupies no file space, whatever its size.
        let mut image = base.clone();
        image.set_section(4, SH_SIZE, u64::MAX);
        assert_eq!(image.codes(), ["ELFH-007"]);
    }
}

#[test]
fn elfh_014_file_size_exceeds_memory_size() {
    let mut builder = Builder::hardened(ELF64_LE);
    builder.segments[1].filesz = 32;
    builder.segments[1].memsz = 32;
    assert_eq!(builder.build().codes(), ["ELFH-007"]);
    builder.segments[1].memsz = 31;
    let analysis = builder.build().analyze();
    assert_eq!(codes(&analysis), ["ELFH-007", "ELFH-014"]);
    assert_eq!(
        kind(&analysis, "ELFH-014"),
        Some(FindingKind::FileSizeExceedsMemorySize { first: 1, count: 1 })
    );
}

#[test]
fn elfh_015_header_table_beyond_file() {
    for format in ALL_FORMATS {
        let base = Builder::hardened(format).build();

        let mut image = base.clone();
        image.set_header(E_PHOFF, u64::MAX);
        assert_eq!(image.codes(), ["ELFH-007", "ELFH-015"]);
        assert_eq!(
            kind(&image.analyze(), "ELFH-015"),
            Some(FindingKind::HeaderTableBeyondFile {
                table: HeaderTable::Program,
                declared: 3,
                in_file: 0,
            })
        );

        let mut image = base.clone();
        image.set_header(E_SHOFF, u64::MAX);
        assert_eq!(image.codes(), ["ELFH-009", "ELFH-015", "ELFH-019"]);

        // One section more than the file holds: the present ones are still used.
        let mut image = base.clone();
        image.set_header(E_SHNUM, base.shnum as u64 + 1);
        assert_eq!(image.codes(), ["ELFH-007", "ELFH-015"]);
        assert_eq!(
            kind(&image.analyze(), "ELFH-015"),
            Some(FindingKind::HeaderTableBeyondFile {
                table: HeaderTable::Section,
                declared: base.shnum as u64 + 1,
                in_file: base.shnum as u64,
            })
        );
    }
}

#[test]
fn elfh_016_header_entry_too_small() {
    for format in ALL_FORMATS {
        let base = Builder::hardened(format).build();

        let mut image = base.clone();
        let entry_size = format.phdr_size() as u16 - 1;
        image.set_header(E_PHENTSIZE, u64::from(entry_size));
        assert_eq!(image.codes(), ["ELFH-007", "ELFH-016"]);
        assert_eq!(
            kind(&image.analyze(), "ELFH-016"),
            Some(FindingKind::HeaderEntryTooSmall { table: HeaderTable::Program, entry_size })
        );

        let mut image = base.clone();
        image.set_header(E_SHENTSIZE, 0);
        assert_eq!(image.codes(), ["ELFH-009", "ELFH-016", "ELFH-019"]);
    }
}

#[test]
fn elfh_018_header_limits() {
    let image = Builder::hardened(ELF64_LE).build();
    let shnum = image.shnum as u32;
    assert_eq!(shnum, 4); // null, .dynsym, .dynstr, .shstrtab

    let exact = Limits::DEFAULT
        .with_max_program_headers(3)
        .with_max_section_headers(shnum);
    let analysis = analyze_with(&image, exact, Policy::DEFAULT);
    assert_eq!(codes(&analysis), ["ELFH-007"]);

    let limits = Limits::DEFAULT.with_max_section_headers(1);
    let analysis = analyze_with(&image, limits, Policy::DEFAULT);
    assert_eq!(codes(&analysis), ["ELFH-009", "ELFH-018"]);
    assert_eq!(
        kind(&analysis, "ELFH-018"),
        Some(FindingKind::HeaderCountLimited { table: HeaderTable::Section, skipped: 3 })
    );
    assert_eq!(
        analysis.summary().stack_protector,
        StackProtector::Undetermined(ScanOutcome::BudgetExhausted)
    );

    // PT_GNU_STACK is header 2: unseen, so it must not be called missing.
    let limits = Limits::DEFAULT.with_max_program_headers(2);
    let analysis = analyze_with(&image, limits, Policy::DEFAULT);
    assert_eq!(codes(&analysis), ["ELFH-007", "ELFH-018"]);
    assert_eq!(
        kind(&analysis, "ELFH-018"),
        Some(FindingKind::HeaderCountLimited { table: HeaderTable::Program, skipped: 1 })
    );
}

#[test]
fn elfh_020_version() {
    let mut image = Builder::hardened(ELF32_LE).build();
    image.set_header(E_VERSION, 2);
    let analysis = image.analyze();
    assert_eq!(codes(&analysis), ["ELFH-007", "ELFH-020"]);
    assert_eq!(
        kind(&analysis, "ELFH-020"),
        Some(FindingKind::VersionNotCurrent { ident: 1, file: 2 })
    );

    let mut image = Builder::hardened(ELF32_LE).build();
    image.bytes[6] = 0; // EI_VERSION
    assert_eq!(
        kind(&image.analyze(), "ELFH-020"),
        Some(FindingKind::VersionNotCurrent { ident: 0, file: 1 })
    );
}

#[test]
fn elfh_022_unreadable_section_names() {
    for format in ALL_FORMATS {
        // Sections: 1 .dynsym, 2 .dynstr, 3 .debug_info, 4 .shstrtab.
        let mut builder = Builder::hardened(format);
        builder.sections.push(Sec::new(".debug_info", SHT_PROGBITS, 0, &[1]));
        let base = builder.build();
        assert_eq!(base.codes(), ["ELFH-005", "ELFH-007"]);

        // Only the name of the debug section is out of range.
        let mut image = base.clone();
        image.set_section(3, SH_NAME, 0xFFFF_FFFF);
        let analysis = image.analyze();
        assert_eq!(codes(&analysis), ["ELFH-007", "ELFH-022"]);
        assert_eq!(
            kind(&analysis, "ELFH-022"),
            Some(FindingKind::SectionNamesUnreadable { first: 3, count: 1 })
        );
        assert_eq!(severity(&analysis, "ELFH-022"), Some(Severity::Low));
        assert_eq!(analysis.summary().debug_sections, None);

        // An empty name table is valid, but every name is outside it.
        let mut image = base.clone();
        image.set_section(4, SH_SIZE, 0);
        assert_eq!(
            kind(&image.analyze(), "ELFH-022"),
            Some(FindingKind::SectionNamesUnreadable { first: 1, count: 4 })
        );

        // Offset 0 means "no name", which is readable.
        for index in 1..=4 {
            image.set_section(index, SH_NAME, 0);
        }
        assert_eq!(image.codes(), ["ELFH-007"]);
        assert_eq!(image.analyze().summary().debug_sections, Some(0));
    }
}

#[test]
fn findings_render_with_code_and_severity() {
    let analysis = analyze_bytes(XTENSA32);
    let finding = analysis.finding("ELFH-004").unwrap();
    assert_eq!(finding.to_string(), "ELFH-004 [info] no PT_GNU_STACK segment");
    assert_eq!(analysis.finding("ELFH-999"), None);
}
