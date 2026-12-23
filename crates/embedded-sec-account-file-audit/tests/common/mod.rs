//! A usual set of files, to which the tests append lines.

use embedded_sec_account_file_audit::{visit_findings, AccountFiles, FileInput, FileOrigin};

pub const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
                          daemon:x:1:1:daemon:/usr/sbin:/bin/false\n";
pub const SHADOW: &str = "root:*:19000:0:99999:7:::\n\
                          daemon:*:19000:0:99999:7:::\n";
pub const GROUP: &str = "root:x:0:\n\
                         daemon:x:1:\n\
                         wheel:x:10:root\n";

/// A run of one character, so never the hash of a real password.
pub fn z(len: usize) -> String {
    "z".repeat(len)
}

/// A complete SHA-512 hash to which only its presence can be objected.
pub fn good_hash() -> String {
    format!("$6$rounds=100000${}${}", z(16), z(86))
}

/// Findings as "severity code file:line", in the order of the report.
pub fn findings(files: &AccountFiles<'_>, origin: FileOrigin) -> Vec<String> {
    let mut all = Vec::new();
    visit_findings(files, origin, |finding| {
        let line = finding.line.map_or(String::new(), |line| format!(":{line}"));
        all.push(format!(
            "{} {} {}{line}",
            finding.severity,
            finding.kind.code(),
            finding.file
        ));
    });
    all
}

/// Audits the usual files with text appended to each. The first appended line is
/// line 3 in passwd and shadow and line 4 in group.
pub fn audit(passwd: &str, shadow: &str, group: &str) -> Vec<String> {
    let passwd = format!("{PASSWD}{passwd}");
    let shadow = format!("{SHADOW}{shadow}");
    let group = format!("{GROUP}{group}");
    let files = AccountFiles::new(
        FileInput::Supplied(passwd.as_bytes()),
        FileInput::Supplied(shadow.as_bytes()),
        FileInput::Supplied(group.as_bytes()),
    );
    findings(&files, FileOrigin::ReleasedImage)
}
