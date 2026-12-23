//! Configurations with nothing to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_mender_config_audit::{
    audit_client, audit_connect, File, Findings, Source, Version,
};

/// No findings with 5.2.1. Line 4 is a place for tests.
pub const CLIENT: &str = r#"{
  "ServerURL": "https://updates.fleet.internal",
  "ArtifactVerifyKey": "/etc/mender/verify.pem"

}"#;

/// No findings with 3.1.1, apart from the terminal that is on (Info). Line 6 is a
/// place for tests.
pub const CONNECT: &str = r#"{
  "User": "support",
  "PortForward": { "Disable": true },
  "Limits": { "Enabled": true, "FileTransfer": {
    "Chroot": "/data/exchange", "MaxFileSize": 1000000 } }

}"#;

pub const NEWEST_CLIENT: Option<Version> = Some(Version::NEWEST_CLIENT);
pub const NEWEST_CONNECT: Option<Version> = Some(Version::NEWEST_CONNECT);
/// The last version of the update client that was written in Go.
pub const GO_CLIENT: Option<Version> = Some(Version::new(3, 5, 3));

/// The text with some lines replaced. Lines count from 1.
pub fn with(text: &str, edits: &[(usize, &str)]) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    for (number, line) in edits {
        lines[*number - 1] = *line;
    }
    lines.join("\n")
}

/// Severity, code without `MENDER-`, and line of each finding. `f` stands before
/// the line in the fallback file. Without a line, there is nothing or `f`.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    assert_eq!(findings.dropped(), 0);
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("MENDER-");
            let mut text = format!("{} {code}", finding.severity);
            if finding.file == Some(File::Fallback) {
                text += " f";
            } else if finding.line.is_some() {
                text += " ";
            }
            if let Some(line) = finding.line {
                text += &line.to_string();
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// All findings of `mender.conf` without a fallback file.
pub fn client(text: &str, version: Option<Version>) -> String {
    let main = Source::Text(text.as_bytes());
    found::<64>(&audit_client(main, Source::Absent, version))
}

/// Findings of [`CLIENT`] with some lines replaced.
pub fn client_with(edits: &[(usize, &str)], version: Option<Version>) -> String {
    client(&with(CLIENT, edits), version)
}

/// Findings of [`CLIENT`] with one more setting in line 4.
pub fn client_and(setting: &str, version: Option<Version>) -> String {
    client_with(&[(4, &format!(", {setting}"))], version)
}

/// All findings of `mender-connect.conf` without a fallback file.
pub fn connect(text: &str, version: Option<Version>) -> String {
    let main = Source::Text(text.as_bytes());
    found::<64>(&audit_connect(main, Source::Absent, version))
}

/// Findings of [`CONNECT`] with some lines replaced, without the terminal.
pub fn connect_with(edits: &[(usize, &str)], version: Option<Version>) -> String {
    let texts = connect(&with(CONNECT, edits), version);
    let texts: Vec<&str> = texts
        .split(", ")
        .filter(|text| *text != "info TERMINAL-ON")
        .collect();
    texts.join(", ")
}

/// Findings of [`CONNECT`] with one more setting in line 6.
pub fn connect_and(setting: &str, version: Option<Version>) -> String {
    connect_with(&[(6, &format!(", {setting}"))], version)
}
