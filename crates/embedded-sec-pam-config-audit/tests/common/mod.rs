//! Shared by the tests. Names and texts are synthetic.

// Not every test file uses every helper.
#![allow(dead_code)]

use embedded_sec_pam_config_audit::{audit, File, Policy, Version};

/// Refuses everybody. Gives no finding.
pub const OTHER: (&str, &str) = (
    "/etc/pam.d/other",
    "auth required pam_deny.so
account required pam_deny.so
password required pam_deny.so
session required pam_deny.so
",
);

/// A current version, and no file is missing.
pub fn current() -> Policy {
    old(1, 7, 4)
}

/// The given version, and no file is missing.
pub fn old(major: u8, minor: u8, patch: u8) -> Policy {
    Policy::new()
        .with_version(Version::new(major, minor, patch))
        .with_all_files()
}

/// Findings such as `high PAM-STACK-OPEN 0:3`, sorted. More than one of the same kind in
/// a line or text end with, for example, ` x2`.
pub fn check(files: &[(&str, &str)], policy: &Policy) -> Vec<String> {
    let files: Vec<File<'_>> = files
        .iter()
        .map(|(path, text)| File::new(path, text.as_bytes()))
        .collect();
    let findings = audit::<128>(&files, policy);
    assert_eq!(findings.dropped(), 0);
    let mut list: Vec<String> = findings
        .iter()
        .map(|finding| {
            let mut line = format!("{} {}", finding.severity, finding.kind.code());
            if let Some(place) = finding.place {
                line += &format!(" {}:{}", place.file, place.line);
            }
            if finding.count > 1 {
                line += &format!(" x{}", finding.count);
            }
            line
        })
        .collect();
    list.sort();
    list
}

/// Judges a whole text as the service `app`, with [`OTHER`] as text 1.
pub fn app(text: &str) -> Vec<String> {
    check(&[("/etc/pam.d/app", text), OTHER], &current())
}

/// Adds sound lines for `account` and `session` at the end.
pub fn complete(lines: &str) -> String {
    format!("{lines}\naccount required pam_unix.so\nsession required pam_unix.so\n")
}

/// Judges lines for `auth` as the service `app`.
pub fn auth(lines: &str) -> Vec<String> {
    app(&complete(lines))
}

/// Compares without regard to the order.
#[track_caller]
pub fn expect(actual: &[String], expected: &[&str], what: &str) {
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{what}");
}
