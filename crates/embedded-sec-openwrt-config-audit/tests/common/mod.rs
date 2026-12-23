//! Shared by the integration tests. All configurations are made up.

#![allow(dead_code)]

use embedded_sec_openwrt_config_audit::{audit, ConfigFile, Finding, Findings, Policy};

pub fn run_with(file: ConfigFile, text: &str, policy: &Policy<'_>) -> Findings<32> {
    let findings = audit::<16, 32>(file, Some(text.as_bytes()), policy);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// `severity CODE line`, with `off` for sections that are switched off.
pub fn show(finding: &Finding) -> String {
    format!(
        "{} {} {}{}",
        finding.severity,
        finding.kind.code(),
        finding.line.map_or("-".to_string(), |line| line.to_string()),
        if finding.inactive { " off" } else { "" }
    )
}

pub fn list(file: ConfigFile, text: &str) -> Vec<String> {
    list_with(file, text, &Policy::new())
}

pub fn list_with(file: ConfigFile, text: &str, policy: &Policy<'_>) -> Vec<String> {
    run_with(file, text, policy).iter().map(show).collect()
}
