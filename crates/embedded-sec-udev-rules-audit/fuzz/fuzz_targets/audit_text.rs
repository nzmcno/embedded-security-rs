#![no_main]

//! Audits the input as one text and as two files, and checks lines and counts. A rule
//! that opens memory is added at the end and must be found.

use embedded_sec_udev_rules_audit::{
    audit, audit_files, DeviceKind, FindingKind, Findings, RulesFile, MAX_FILE_LEN,
};
use libfuzzer_sys::fuzz_target;

/// The empty line ends a rule that goes on.
const OPEN: &[u8] = b"\n\nKERNEL==\"mem\", MODE=\"0666\"\n";

fuzz_target!(|text: &[u8]| {
    let lines = text.split(|byte| *byte == b'\n').count();
    let findings: Findings<256> = audit(text);
    for finding in findings.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        for place in [Some(finding.place), finding.related].into_iter().flatten() {
            if let Some(line) = place.line {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
    }

    let few: Findings<1> = audit(text);
    assert_eq!(few.len() + few.dropped(), findings.len() + findings.dropped());
    assert_eq!(few.highest_severity(), findings.highest_severity());

    // A jump ends at a label in the same file, so none can skip the rule.
    let files = [
        RulesFile::new("10-a.rules", text),
        RulesFile::new("20-b.rules", OPEN),
    ];
    let both: Findings<256> = audit_files(&files);
    let open = FindingKind::WritableByAll(DeviceKind::Memory);
    assert_ne!(both.contains(open), Some(false));

    // The same at the end of the text, where all labels stand in front of it. UTF-16 and
    // texts that are too large are not judged.
    let joined = [text, OPEN].concat();
    let findings: Findings<1024> = audit(&joined);
    if joined.len() <= MAX_FILE_LEN && findings.contains(FindingKind::Utf16) == Some(false) {
        assert_eq!(findings.contains(open), Some(true));
    }
});
