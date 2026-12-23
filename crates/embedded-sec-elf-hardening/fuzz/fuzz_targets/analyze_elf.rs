#![no_main]

use embedded_sec_elf_hardening::{analyze, parse, Limits, Policy, MAX_FINDINGS, MAX_NAME_LEN};
use libfuzzer_sys::fuzz_target;

const MAX_HEADERS: u32 = 64;
const MAX_SYMBOLS: u32 = 1024;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::DEFAULT
        .with_max_program_headers(MAX_HEADERS)
        .with_max_section_headers(MAX_HEADERS);
    let Ok(elf) = parse(data, limits) else {
        return;
    };
    assert!(elf.segments().count() <= MAX_HEADERS as usize);
    assert!(elf.sections().count() <= MAX_HEADERS as usize);
    for section in elf.sections() {
        if let Some(name) = elf.section_name(&section) {
            assert!(name.len() <= MAX_NAME_LEN);
        }
        if let Some(bytes) = elf.section_data(&section) {
            assert_eq!(bytes.len() as u64, section.size);
        }
    }
    let policy = Policy::DEFAULT
        .with_max_symbols(MAX_SYMBOLS)
        .with_max_overlap_steps(2048);
    let analysis = analyze(&elf, &policy);
    assert!(analysis.findings().count() <= MAX_FINDINGS);
    assert!(analysis.summary().symbols_examined <= MAX_SYMBOLS);
});
