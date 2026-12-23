//! Texts with nothing to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_nfs_exports_audit::{audit_files, Findings, Setup, SourceFile, Version};

/// No findings in version 2.8.3 if `/srv` is the root of a file system.
pub const QUIET_EXPORTS: &str = "/srv 10.0.0.5(ro,sync,sec=krb5p)\n";

/// No findings from version 2.2.1 on. More settings of `nfsd` can follow in line 4.
pub const QUIET_CONF: &str = "[nfsd]\nvers3=n\nhost=10.0.0.1\n";

pub const VERSION: Version = Version::new(2, 8, 3);

/// Version 2.8.3, and `/srv` is the root of a file system.
pub fn known() -> Setup<'static> {
    Setup::new()
        .with_version(VERSION)
        .with_file_system_roots(&["/srv"])
}

/// Severity, code without `NFS-`, item and place of each finding. The place is
/// `file:line`, or `-` if there is none. `x2` is the count, `< 0:3` the other place.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    assert_eq!(findings.dropped(), 0);
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let mut text = format!(
                "{} {}",
                finding.severity,
                finding.kind.code().trim_start_matches("NFS-")
            );
            if let Some(item) = finding.kind.item() {
                text += &format!("({})", item.name());
            }
            text += &match finding.place {
                Some(place) => format!(" {}:{}", place.file, place.line.unwrap_or(0)),
                None => String::from(" -"),
            };
            if finding.count > 1 {
                text += &format!(" x{}", finding.count);
            }
            if let Some(place) = finding.related {
                text += &format!(" < {}:{}", place.file, place.line.unwrap_or(0));
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of files of `exports`. The one that says that there is no `nfs.conf` is left
/// out.
pub fn in_exports(texts: &[&[u8]], setup: &Setup<'_>) -> String {
    let files: Vec<SourceFile<'_>> = texts
        .iter()
        .map(|text| SourceFile::exports("", text))
        .collect();
    let findings: Findings<64> = audit_files(&files, setup);
    let texts: Vec<String> = found(&findings)
        .split(", ")
        .filter(|text| *text != "info NO-CONF -")
        .map(String::from)
        .collect();
    texts.join(", ")
}

/// Findings of one text in version 2.8.3 if `/srv` is the root of a file system.
pub fn in_text(text: &str) -> String {
    in_exports(&[text.as_bytes()], &known())
}

/// The same for the share `/srv` with these clients.
pub fn with_clients(clients: &str) -> String {
    in_text(&format!("/srv {clients}\n"))
}

/// The same for one machine with these options.
pub fn with_options(options: &str) -> String {
    with_clients(&format!("10.0.0.5({options})"))
}

/// Findings of `nfs.conf` in file 1. File 0 is a quiet `exports`.
pub fn in_conf(text: &str, setup: &Setup<'_>) -> String {
    let files = [
        SourceFile::exports("/etc/exports", QUIET_EXPORTS.as_bytes()),
        SourceFile::nfs_conf("/etc/nfs.conf", text.as_bytes()),
    ];
    let findings: Findings<64> = audit_files(&files, setup);
    found(&findings)
}

/// The same for lines behind the quiet settings, from line 4 on, in version 2.8.3.
pub fn with_settings(lines: &str) -> String {
    in_conf(&format!("{QUIET_CONF}{lines}\n"), &known())
}
