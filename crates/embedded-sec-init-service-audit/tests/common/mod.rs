//! Short forms for audits of synthetic files.

// Every test file uses only some of these.
#![allow(dead_code)]

use embedded_sec_init_service_audit::{
    visit_findings, FileInput, Finding, ImagePurpose, InitFile, InitFiles,
};

/// All findings, in the order of the visitor.
pub fn visited(files: &InitFiles<'_>, purpose: ImagePurpose) -> Vec<Finding> {
    let mut all = Vec::new();
    visit_findings(files, purpose, |finding| all.push(finding));
    all
}

/// Severity, code without `ISA-`, and line or `-`.
fn show(finding: &Finding) -> String {
    let code = finding.kind.code();
    let code = code.strip_prefix("ISA-").unwrap_or(code);
    let line = finding.line.map_or("-".to_owned(), |line| line.to_string());
    format!("{} {code} {line}", finding.severity)
}

fn of_file(files: &InitFiles<'_>, purpose: ImagePurpose, file: InitFile) -> Vec<String> {
    visited(files, purpose)
        .iter()
        .filter(|finding| finding.file == file)
        .map(show)
        .collect()
}

pub fn inittab_for(purpose: ImagePurpose, input: FileInput<'_>) -> Vec<String> {
    let files = InitFiles::new(input, FileInput::Absent);
    of_file(&files, purpose, InitFile::Inittab)
}

pub fn inetd_for(input: FileInput<'_>) -> Vec<String> {
    let files = InitFiles::new(FileInput::Absent, input);
    of_file(&files, ImagePurpose::Release, InitFile::InetdConf)
}

pub fn inittab(text: &str) -> Vec<String> {
    inittab_for(ImagePurpose::Release, FileInput::Supplied(text.as_bytes()))
}

pub fn inetd(text: &str) -> Vec<String> {
    inetd_for(FileInput::Supplied(text.as_bytes()))
}

/// Findings of a command in inittab.
pub fn command(process: &str) -> Vec<String> {
    inittab(&format!("::once:{process}\n"))
}

/// Findings of a server in inetd.conf, behind a port that says nothing.
pub fn server(program: &str) -> Vec<String> {
    inetd(&format!("9999 stream tcp nowait nobody {program}\n"))
}
