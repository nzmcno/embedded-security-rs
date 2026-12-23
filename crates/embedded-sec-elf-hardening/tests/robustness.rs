//! Property tests: no input makes the crate panic or exceed its bounds.

mod common;

use common::*;
use embedded_sec_elf_hardening::{
    analyze, parse, Limits, Policy, Severity, MAX_FINDINGS, MAX_NAME_LEN,
};
use proptest::prelude::*;

const LIMITS: Limits = Limits::DEFAULT
    .with_max_program_headers(32)
    .with_max_section_headers(32);
const POLICY: Policy = Policy::DEFAULT
    .with_max_symbols(256)
    .with_max_overlap_steps(128);

fn exercise(bytes: &[u8]) {
    let Ok(elf) = parse(bytes, LIMITS) else {
        return;
    };
    assert!(elf.segments().count() <= 32);
    assert!(elf.sections().count() <= 32);
    for section in elf.sections() {
        assert_eq!(elf.section(section.index), Some(section));
        if let Some(name) = elf.section_name(&section) {
            assert!(name.len() <= MAX_NAME_LEN);
        }
        if let Some(data) = elf.section_data(&section) {
            assert_eq!(data.len() as u64, section.size);
        }
    }

    let analysis = analyze(&elf, &POLICY);
    let findings: Vec<_> = analysis.findings().copied().collect();
    assert!(findings.len() <= MAX_FINDINGS);
    assert!(analysis.summary().symbols_examined <= 256);
    let highest = findings.iter().map(|f| f.severity).max();
    assert_eq!(analysis.highest_severity(), highest);
    assert!(highest >= Some(Severity::Info)); // the stack-protector check always reports
    for finding in &findings {
        assert!(finding.to_string().starts_with("ELFH-"));
    }
    assert_eq!(analyze(&elf, &POLICY), analysis);
}

fn any_format() -> impl Strategy<Value = Format> {
    prop::sample::select(ALL_FORMATS.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        exercise(&bytes);
    }

    #[test]
    fn arbitrary_bytes_after_a_valid_ident_never_panic(
        class in 1u8..=2,
        encoding in 1u8..=2,
        body in prop::collection::vec(any::<u8>(), 0..1024),
    ) {
        let mut bytes = vec![0x7F, b'E', b'L', b'F', class, encoding, 1];
        bytes.extend_from_slice(&body);
        exercise(&bytes);
    }

    #[test]
    fn mutated_files_never_panic(
        format in any_format(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..32),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let mut builder = Builder::hardened(format);
        builder.symbols(SHT_SYMTAB, &["main", "__stack_chk_guard"]);
        let mut bytes = builder.build().bytes;
        for (at, value) in flips {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if truncate {
            let len = cut.index(bytes.len());
            bytes.truncate(len);
        }
        exercise(&bytes);
    }

    #[test]
    fn extreme_header_fields_never_panic(
        format in any_format(),
        field in prop::sample::select(vec![
            E_ENTRY, E_PHOFF, E_SHOFF, E_PHENTSIZE, E_PHNUM, E_SHENTSIZE, E_SHNUM, E_SHSTRNDX,
        ]),
        value in prop_oneof![any::<u64>(), 0u64..700, (u64::MAX - 64)..=u64::MAX],
    ) {
        let mut image = Builder::hardened(format).build();
        image.set_header(field, value);
        exercise(&image.bytes);
    }

    #[test]
    fn extreme_segments_never_panic(
        format in any_format(),
        fields in prop::collection::vec(
            (0u32..=8, 0u32..=7, any::<u64>(), any::<u64>(), any::<u64>(), any::<u64>()),
            0..40,
        ),
    ) {
        let mut builder = Builder::hardened(format);
        for (kind, flags, offset, vaddr, filesz, memsz) in fields {
            builder.segments.push(Seg { kind, flags, offset, vaddr, filesz, memsz });
        }
        exercise(&builder.build().bytes);
    }
}
