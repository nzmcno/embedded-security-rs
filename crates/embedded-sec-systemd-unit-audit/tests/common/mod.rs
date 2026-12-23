//! Short forms for audits of synthetic units.

// Every test file uses only some of these.
#![allow(dead_code)]

use embedded_sec_systemd_unit_audit::{
    visit_findings, Activation, Finding, ImagePurpose, Protections, Unit, UnitKind,
};

/// All findings, in the order of the visitor, and the protections.
pub fn visited(unit: &Unit<'_>, purpose: ImagePurpose) -> (Vec<Finding>, Protections) {
    let mut all = Vec::new();
    let protections = visit_findings(unit, purpose, |finding| all.push(finding));
    (all, protections)
}

/// Severity and code without `SUA-`.
pub fn name(finding: &Finding) -> String {
    let code = finding.kind.code();
    let code = code.strip_prefix("SUA-").unwrap_or(code);
    format!("{} {code}", finding.severity)
}

pub fn findings(kind: UnitKind, files: &[&str]) -> Vec<Finding> {
    let files: Vec<&[u8]> = files.iter().map(|file| file.as_bytes()).collect();
    let unit = Unit::new(kind, &files, Activation::Started);
    visited(&unit, ImagePurpose::Release).0
}

pub fn protections(files: &[&str]) -> Protections {
    let files: Vec<&[u8]> = files.iter().map(|file| file.as_bytes()).collect();
    let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
    visited(&unit, ImagePurpose::Release).1
}

/// Findings with a line, each with `file:line` at the end.
fn with_lines(kind: UnitKind, files: &[&str]) -> Vec<String> {
    findings(kind, files)
        .iter()
        .filter_map(|finding| {
            let (file, line) = (finding.file?, finding.line?);
            Some(format!("{} {file}:{line}", name(finding)))
        })
        .collect()
}

pub fn service(files: &[&str]) -> Vec<String> {
    with_lines(UnitKind::Service, files)
}

pub fn socket(files: &[&str]) -> Vec<String> {
    with_lines(UnitKind::Socket, files)
}

/// Findings about the whole unit or a whole file.
pub fn whole(kind: UnitKind, files: &[&str]) -> Vec<String> {
    findings(kind, files)
        .iter()
        .filter(|finding| finding.line.is_none())
        .map(name)
        .collect()
}

/// Findings of single lines, without the lines.
fn names(kind: UnitKind, text: &str) -> Vec<String> {
    findings(kind, &[text])
        .iter()
        .filter(|finding| finding.line.is_some())
        .map(name)
        .collect()
}

/// Findings of a command whose input is `/dev/null`.
pub fn command(value: &str) -> Vec<String> {
    names(
        UnitKind::Service,
        &format!("[Service]\nExecStart={value}\n"),
    )
}

/// Findings of a command with this value of `StandardInput`.
pub fn command_from(input: &str, value: &str) -> Vec<String> {
    names(
        UnitKind::Service,
        &format!("[Service]\nStandardInput={input}\nExecStart={value}\n"),
    )
}

/// Findings of lines in the section `[Socket]`.
pub fn listen(lines: &str) -> Vec<String> {
    names(UnitKind::Socket, &format!("[Socket]\n{lines}\n"))
}
