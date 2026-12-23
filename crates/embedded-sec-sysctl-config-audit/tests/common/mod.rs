//! Short forms for audits of synthetic files.

// Every test file uses only some of these.
#![allow(dead_code)]

use embedded_sec_sysctl_config_audit::{
    visit_findings, ConfigFile, DeviceRole, Finding, FindingKind, Tool,
};

/// All findings, in the order of the visitor.
pub fn visited(files: &[ConfigFile<'_>], tool: Tool, role: DeviceRole) -> Vec<Finding> {
    let mut all = Vec::new();
    visit_findings(files, tool, role, |finding| all.push(finding));
    all
}

fn is_summary(finding: &Finding) -> bool {
    matches!(finding.kind, FindingKind::SettingsMissing(_))
}

fn code(finding: &Finding) -> &'static str {
    let code = finding.kind.code();
    code.strip_prefix("SCA-").unwrap_or(code)
}

/// Severity, code without `SCA-`, and line, for one file. The number of missing settings is left
/// out.
pub fn audit(text: &str, tool: Tool, role: DeviceRole) -> Vec<String> {
    let files = [ConfigFile::plain(text.as_bytes())];
    // Tools that read directories need a place.
    let in_etc = [ConfigFile::new(
        embedded_sec_sysctl_config_audit::Place::Etc,
        b"50-x.conf",
        text.as_bytes(),
    )];
    let files = match tool {
        Tool::ProcpsSystem | Tool::SystemdSysctl => &in_etc,
        _ => &files,
    };
    visited(files, tool, role)
        .iter()
        .filter(|finding| !is_summary(finding))
        .map(|finding| {
            let line = finding.line.map_or("-".to_owned(), |line| line.to_string());
            format!("{} {} {line}", finding.severity, code(finding))
        })
        .collect()
}

/// As [`audit`], for several files, with file index and line.
pub fn audit_files(files: &[ConfigFile<'_>], tool: Tool, role: DeviceRole) -> Vec<String> {
    let show = |number: Option<u32>| number.map_or("-".to_owned(), |number| number.to_string());
    visited(files, tool, role)
        .iter()
        .filter(|finding| !is_summary(finding))
        .map(|finding| {
            let file = show(finding.file.map(u32::from));
            let line = show(finding.line);
            format!("{} {} {file}:{line}", finding.severity, code(finding))
        })
        .collect()
}

/// For a router with `sysctl -p` of procps.
pub fn router(text: &str) -> Vec<String> {
    audit(text, Tool::ProcpsLoad, DeviceRole::Router)
}

/// For a host with `sysctl -p` of procps.
pub fn host(text: &str) -> Vec<String> {
    audit(text, Tool::ProcpsLoad, DeviceRole::Host)
}
