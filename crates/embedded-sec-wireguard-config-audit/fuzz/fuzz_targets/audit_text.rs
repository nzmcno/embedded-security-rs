#![no_main]

//! Audits the input as text and compares some results with a simple reading of
//! the lines.

use embedded_sec_wireguard_config_audit::{audit_text, Consumer, FindingKind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    // The crate reports a byte order mark and reads on.
    let content = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    let lines = || content.split(|byte| *byte == b'\n');
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    let peers = lines()
        .map(|line| line.split(|byte| *byte == b'#').next().unwrap_or(line))
        .filter(|line| line.trim_ascii().eq_ignore_ascii_case(b"[peer]"))
        .count();

    for consumer in [Consumer::WgQuick, Consumer::Wg] {
        let findings = audit_text::<4, 16, 256>(text, consumer);
        assert_eq!(findings.contains(FindingKind::Utf16), is_utf16);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            assert!(finding.location.line().unwrap_or(1) as usize <= lines().count());
            assert!(finding.location.peer().unwrap_or(0) as usize <= peers);
        }
        if findings.dropped() == 0 && !is_utf16 {
            assert_eq!(findings.contains(FindingKind::NoPeers), peers == 0);
            assert_eq!(findings.contains(FindingKind::TooManyPeers), peers > 4);
        }

        let few = audit_text::<4, 16, 1>(text, consumer);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
