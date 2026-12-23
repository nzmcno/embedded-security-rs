//! A configuration with little to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_sshd_config_audit::{audit, FindingKind, Findings, Input, OpenSshVersion, Scope};

/// Seven lines. With a current version the only finding is the one about
/// defaults.
pub const QUIET: &str = "PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
AllowGroups admins
DisableForwarding yes
ListenAddress 192.0.2.10
";

pub const fn version(major: u8, minor: u8) -> Option<OpenSshVersion> {
    Some(OpenSshVersion::new(major, minor))
}

/// Audits a file with ample capacity.
pub fn audit_file(text: &str, version: Option<OpenSshVersion>) -> Findings<64> {
    let findings = audit(text.as_bytes(), Input::File, version);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// Severity, code without `SSHD-`, and line of each finding, line 0 if there is
/// none. `*` marks those that concern some connections.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("SSHD-");
            let mark = if finding.scope == Scope::SomeConnections { "*" } else { "" };
            format!("{} {code} {}{mark}", finding.severity, finding.line.unwrap_or(0))
        })
        .collect();
    texts.join(", ")
}

/// Puts lines in front of [`QUIET`], which loses the keywords that they set.
pub fn with(first_lines: &str) -> String {
    let name = |line: &str| line.split(' ').next().unwrap_or_default().to_ascii_lowercase();
    let mut text = format!("{first_lines}\n");
    for line in QUIET.lines() {
        if first_lines.lines().all(|first| name(first) != name(line)) {
            text += line;
            text += "\n";
        }
    }
    text
}

/// Findings of a file for the newest version, without the one about defaults.
pub fn found_in(text: &str) -> String {
    let findings = audit_file(text, Some(OpenSshVersion::NEWEST_COMPARED));
    assert!(findings.contains(FindingKind::DefaultsAssumed));
    let texts = found(&findings);
    let texts: Vec<&str> = texts
        .split(", ")
        .filter(|text| *text != "info DEFAULTS-ASSUMED 0")
        .collect();
    texts.join(", ")
}

/// Findings with these lines in front.
pub fn before(first_lines: &str) -> String {
    found_in(&with(first_lines))
}

/// Findings with these lines after [`QUIET`], from line 8 on.
pub fn after(last_lines: &str) -> String {
    found_in(&format!("{QUIET}{last_lines}\n"))
}
