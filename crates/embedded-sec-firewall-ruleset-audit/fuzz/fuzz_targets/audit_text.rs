#![no_main]

//! Audits the input as IPv4 and IPv6 text and compares some results with a simple
//! reading of the lines.

use embedded_sec_firewall_ruleset_audit::{audit, FindingKind, Settings};
use libfuzzer_sys::fuzz_target;

/// Removes the white space that the crate ignores. `trim_ascii` removes more.
fn trim(line: &[u8]) -> &[u8] {
    let is_text = |byte: &u8| !matches!(byte, b' ' | b'\t' | b'\r');
    let start = line.iter().position(is_text).unwrap_or(line.len());
    let end = line.iter().rposition(is_text).map_or(start, |last| last + 1);
    &line[start..end]
}

fuzz_target!(|text: &[u8]| {
    let settings = Settings::new()
        .with_outside_interfaces(&["eth0"])
        .with_work_limit(200_000);
    let lines = text.split(|byte| *byte == b'\n').count();
    let has_filter = text
        .split(|byte| *byte == b'\n')
        .any(|line| trim(line) == b"*filter");

    let findings = audit::<8, 64, 256>(text, Some(text), &settings);
    for finding in findings.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        assert!(finding.location.line().unwrap_or(1) as usize <= lines);
        assert!(finding.location.chain().unwrap_or(0) <= 8);
    }
    let is_other_family = findings.contains(FindingKind::WrongFamily) != Some(false);
    if findings.dropped() == 0 && !is_other_family {
        assert_eq!(
            findings.contains(FindingKind::FilterMissing),
            Some(!has_filter)
        );
    }

    let few = audit::<8, 64, 1>(text, Some(text), &settings);
    assert_eq!(
        few.len() + few.dropped(),
        findings.len() + findings.dropped()
    );
    assert_eq!(few.highest_severity(), findings.highest_severity());
});
