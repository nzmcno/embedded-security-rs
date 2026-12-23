#![no_main]

//! Audits the input in several ways and compares the results.

use embedded_sec_sshd_config_audit::{audit, FindingKind, Findings, Input, OpenSshVersion};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let lines = text.split(|byte| *byte == b'\n').count();
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    let versions = [
        None,
        Some(OpenSshVersion::OLDEST_COMPARED),
        Some(OpenSshVersion::new(8, 6)),
        Some(OpenSshVersion::NEWEST_COMPARED),
    ];
    for version in versions {
        for input in [Input::File, Input::Effective] {
            let findings: Findings<256> = audit(text, input, version);
            assert_eq!(findings.contains(FindingKind::Utf16), is_utf16);
            for finding in findings.iter() {
                assert!(finding.to_string().contains(finding.kind.code()));
                for line in [finding.line, finding.related].into_iter().flatten() {
                    assert!((1..=lines).contains(&(line as usize)));
                }
            }
            let has_nul = !is_utf16 && text.contains(&0);
            assert_eq!(findings.contains(FindingKind::NulByte), has_nul);
            if findings.dropped() == 0 && !is_utf16 && !has_nul {
                let is_dump = input == Input::Effective;
                assert_eq!(findings.contains(FindingKind::OneConnection), is_dump);
            }

            let few: Findings<1> = audit(text, input, version);
            assert_eq!(
                few.len() + few.dropped(),
                findings.len() + findings.dropped()
            );
            assert_eq!(few.highest_severity(), findings.highest_severity());
        }
    }
});
