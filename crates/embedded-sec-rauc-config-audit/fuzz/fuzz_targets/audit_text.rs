#![no_main]

//! Audits the input as both kinds of files and compares the results.

use embedded_sec_rauc_config_audit::{
    audit_config, audit_manifest, FindingKind, Findings, RaucVersion,
};
use libfuzzer_sys::fuzz_target;

fn check(text: &[u8], all: &Findings<256>, few: &Findings<1>) {
    let lines = text.split(|byte| *byte == b'\n').count();
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    if all.dropped() == 0 {
        assert_eq!(all.contains(FindingKind::Utf16), is_utf16);
    }
    for finding in all.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=lines).contains(&(line as usize)));
        }
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fuzz_target!(|text: &[u8]| {
    let versions = [
        None,
        Some(RaucVersion::OLDEST_COMPARED),
        Some(RaucVersion::new(1, 6, 0)),
        Some(RaucVersion::NEWEST_COMPARED),
    ];
    for version in versions {
        check(text, &audit_config(text, version), &audit_config(text, version));
        check(text, &audit_manifest(text, version), &audit_manifest(text, version));
    }
});
