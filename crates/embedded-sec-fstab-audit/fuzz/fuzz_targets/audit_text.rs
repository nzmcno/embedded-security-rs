#![no_main]

//! Audits the input for each reader and compares the results. The first line also
//! serves as a removable source.

use embedded_sec_fstab_audit::{audit, Context, FindingKind, Findings, Reader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let lines = text.split(|byte| *byte == b'\n').count();
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    let hints = [text
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default()];
    for reader in [
        Reader::Unknown,
        Reader::UtilLinux,
        Reader::UtilLinuxBefore2_27,
        Reader::BusyBox,
        Reader::Systemd,
    ] {
        let context = Context::new(reader).with_removable(&hints);
        let findings: Findings<256> = audit(text, &context);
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

        let few: Findings<1> = audit(text, &context);
        assert_eq!(few.len() + few.dropped(), findings.len() + findings.dropped());
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
