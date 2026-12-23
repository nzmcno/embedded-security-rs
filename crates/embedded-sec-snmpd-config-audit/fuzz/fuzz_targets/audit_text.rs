#![no_main]

//! Audits the input as both kinds of file and compares the results.

use embedded_sec_snmpd_config_audit::{audit, FindingKind, Findings, Input};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let lines = text.split(|byte| *byte == b'\n').count();
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    for input in [Input::Config, Input::Persistent] {
        let findings: Findings<256> = audit(text, input);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            for line in [finding.line, finding.related].into_iter().flatten() {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        if findings.dropped() == 0 {
            let has_nul = !is_utf16 && text.contains(&0);
            assert_eq!(findings.contains(FindingKind::Utf16), Some(is_utf16));
            assert_eq!(findings.contains(FindingKind::NulByte), Some(has_nul));
        }

        let few: Findings<1> = audit(text, input);
        assert_eq!(few.len() + few.dropped(), findings.len() + findings.dropped());
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
