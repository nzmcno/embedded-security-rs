//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_sudoers_audit::{
    audit_doas, audit_sudoers, File, Findings, Policy, Program, Version,
};

/// First line of the main text in most tests. It gives no finding.
pub const BASE: &str = "Defaults secure_path=/usr/sbin:/usr/bin\n";

/// The version of sudo that these tests take for the newest.
pub const POLICY: Policy<'static> = Policy::new(Program::Sudo(Version::new(1, 9, 17, 2)));

pub fn version(minor: u8, patch: u8, level: u8) -> Policy<'static> {
    Policy::new(Program::Sudo(Version::new(1, minor, patch, level)))
}

/// For example `high SDO-COMMAND-FULL 0:2 vi`: severity, code, index of the file with the
/// line, and the name if there is one. `-` stands for no place.
fn lines(findings: &Findings<64>) -> Vec<String> {
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| {
            let place = match finding.place {
                Some(place) => format!("{}:{}", place.file, place.line),
                None => String::from("-"),
            };
            let option = finding.option.map(|name| format!(" {name}")).unwrap_or_default();
            format!("{} {} {place}{option}", finding.severity, finding.kind.code())
        })
        .collect()
}

/// Audits files with names. The first one is the main one.
pub fn list(files: &[(&str, &str)], policy: &Policy<'_>) -> Vec<String> {
    let files: Vec<File<'_>> = files
        .iter()
        .map(|(name, text)| File::new(name, text.as_bytes()))
        .collect();
    lines(&audit_sudoers(&files, policy))
}

/// Audits a text behind `BASE`, so that it starts in line 2.
#[track_caller]
pub fn check_with(policy: &Policy<'_>, text: &str, expected: &[&str]) {
    let whole = format!("{BASE}{text}");
    let findings = list(&[("/etc/sudoers", whole.as_str())], policy);
    assert_eq!(findings, expected, "{text}");
}

#[track_caller]
pub fn check(text: &str, expected: &[&str]) {
    check_with(&POLICY, text, expected);
}

/// Audits a text as `doas.conf`. The last line gets its line feed here.
#[track_caller]
pub fn check_doas_with(policy: &Policy<'_>, text: &str, expected: &[&str]) {
    let end = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
    let findings = lines(&audit_doas(format!("{text}{end}").as_bytes(), policy));
    assert_eq!(findings, expected, "{text}");
}

#[track_caller]
pub fn check_doas(text: &str, expected: &[&str]) {
    check_doas_with(&POLICY, text, expected);
}
