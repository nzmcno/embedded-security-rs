#![no_main]

//! Audits the input for each version and compares the results.

use embedded_sec_openvpn_config_audit::{audit, FindingKind, Findings, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let lines = text.split(|byte| *byte == b'\n').count();
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    for version in [None, Some(Version::V2_4), Some(Version::V2_7)] {
        let findings: Findings<256> = audit(text, version);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            for line in [finding.line, finding.related].into_iter().flatten() {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        if findings.dropped() == 0 {
            assert_eq!(findings.contains(FindingKind::Utf16), Some(is_utf16));
        }

        let few: Findings<1> = audit(text, version);
        assert_eq!(few.len() + few.dropped(), findings.len() + findings.dropped());
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
