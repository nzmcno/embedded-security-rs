//! A short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_udev_rules_audit::{audit, audit_files, Findings, Place, RulesFile};

/// `line`, or `file:line`. 0 if there is no line.
fn position(place: Place) -> String {
    let line = place.line.unwrap_or(0);
    match place.file {
        Some(file) => format!("{file}:{line}"),
        None => line.to_string(),
    }
}

/// Severity, code without `UDEV-`, kind of device or source of text, and place of each
/// finding. `>` precedes the related place.
pub fn short<const N: usize>(findings: &Findings<N>) -> String {
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("UDEV-");
            let mut text = format!("{} {code}", finding.severity);
            if let Some(device) = finding.kind.device() {
                text += &format!("({device:?})");
            }
            if let Some(source) = finding.kind.text_source() {
                text += &format!("({source:?})");
            }
            text += &format!(" {}", position(finding.place));
            if let Some(related) = finding.related {
                text += &format!(">{}", position(related));
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of a text.
pub fn check(text: &str) -> String {
    let findings: Findings<64> = audit(text.as_bytes());
    assert_eq!(findings.dropped(), 0);
    short(&findings)
}

/// Findings of several files.
pub fn check_files(files: &[(&str, &str)]) -> String {
    let files: Vec<RulesFile> = files
        .iter()
        .map(|(name, text)| RulesFile::new(name, text.as_bytes()))
        .collect();
    let findings: Findings<64> = audit_files(&files);
    assert_eq!(findings.dropped(), 0);
    short(&findings)
}

/// Compares the findings of single rules. The place is always line 1 and left out.
pub fn check_each(cases: &[(&str, &str)]) {
    for (rule, expected) in cases {
        let found = check(rule);
        let found: Vec<&str> = found
            .split(", ")
            .map(|finding| finding.strip_suffix(" 1").unwrap_or(finding))
            .collect();
        assert_eq!(found.join(", "), *expected, "{rule}");
    }
}
