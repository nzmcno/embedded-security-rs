//! A configuration with little to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_snmpd_config_audit::{audit, Findings, Input};

/// Two lines. The only finding is that the user can read.
pub const QUIET: &str = "agentaddress udp:192.0.2.10:1161
rouser monitor priv .1.3.6.1.2.1
";

/// Audits with ample capacity.
pub fn audit_text(text: &[u8], input: Input) -> Findings<128> {
    let findings = audit(text, input);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// Severity, code without `SNMPD-`, and line of each finding, line 0 if there is
/// none. `>` precedes the related line and `*` the number of places.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("SNMPD-");
            let mut text = format!("{} {code} {}", finding.severity, finding.line.unwrap_or(0));
            if let Some(related) = finding.related {
                text += &format!(">{related}");
            }
            if finding.count > 1 {
                text += &format!("*{}", finding.count);
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of a whole configuration.
pub fn config(text: &str) -> String {
    found(&audit_text(text.as_bytes(), Input::Config))
}

/// Findings of a persistent file.
pub fn persistent(text: &str) -> String {
    found(&audit_text(text.as_bytes(), Input::Persistent))
}

/// Findings with these lines after [`QUIET`], from line 3 on.
pub fn after(lines: &str) -> String {
    without(&config(&format!("{QUIET}{lines}\n")), "info USER-READ 2")
}

/// Findings with these lines after a user, from line 2 on, and without an address.
pub fn listening(lines: &str) -> String {
    let text = format!("rouser monitor priv .1.3.6.1.2.1\n{lines}\n");
    without(&config(&text), "info USER-READ 1")
}

/// Removes one expected finding.
fn without(texts: &str, expected: &str) -> String {
    let mut texts: Vec<&str> = texts.split(", ").collect();
    let position = texts.iter().position(|text| *text == expected);
    texts.remove(position.expect("the user of the quiet lines can read"));
    texts.join(", ")
}
