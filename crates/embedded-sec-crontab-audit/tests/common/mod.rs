//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind};

/// For example `low CTB-TIME-STEP 0:2 minute`: severity, code without its common
/// beginning, index of the file with the line, and the name if there is one.
pub fn list(files: &[(FileKind, &str, &str)], program: CronProgram) -> Vec<String> {
    let files: Vec<File<'_>> = files
        .iter()
        .map(|(kind, name, text)| File::new(*kind, name, text.as_bytes()))
        .collect();
    let findings = audit_crontabs::<64>(&files, program);
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| {
            let place = finding.place.map_or(String::from("-"), |place| {
                format!("{}:{}", place.file, place.line)
            });
            let option = finding.option.map(|name| format!(" {name}")).unwrap_or_default();
            let code = finding.kind.code().strip_prefix("CTB-").unwrap();
            format!("{} {code} {place}{option}", finding.severity)
        })
        .collect()
}

/// Judges one text with the name `root`. The places are only lines, without the index
/// of the file.
#[track_caller]
pub fn check_file(kind: FileKind, program: CronProgram, text: &str, expected: &[&str]) {
    let findings: Vec<String> = list(&[(kind, "root", text)], program)
        .iter()
        .map(|line| line.replace(" 0:", " "))
        .collect();
    assert_eq!(findings, expected, "{text}");
}

/// Judges a command in a crontab of an account, read by the cron of Debian. The note
/// about unknown programs is left out, and so are the places.
#[track_caller]
pub fn check_as(account: &str, command: &str, expected: &[&str]) {
    let text = format!("0 5 * * * {command}\n");
    let file = (FileKind::User, account, text.as_str());
    let findings: Vec<String> = list(&[file], CronProgram::Debian)
        .iter()
        .map(|line| line.replace(" 0:1", ""))
        .filter(|line| line != "info NOT-JUDGED")
        .collect();
    assert_eq!(findings, expected, "{command}");
}

#[track_caller]
pub fn check(command: &str, expected: &[&str]) {
    check_as("root", command, expected);
}
