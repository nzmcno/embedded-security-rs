//! Short forms for tests.

// Not every test file uses all of them.
#![allow(dead_code)]

use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, Findings, Format, OpkgVariant, Place, Setup,
};

/// All files, and an opkg that is not known.
pub const ALL: Setup = Setup::new(Coverage::AllFiles, OpkgVariant::Unknown);

/// A source of apt without any finding.
pub const GOOD_LIST: &str =
    "deb [signed-by=/usr/share/keyrings/own.gpg] https://example.org/debian stable main\n";

/// A source of apk without any finding.
pub const GOOD_REPOSITORY: &str = "https://example.org/alpine/v3.22/main\n";

fn place(place: Place) -> String {
    match (place.file, place.line) {
        (Some(file), Some(line)) => format!("{file}:{line}"),
        (Some(file), None) => format!("{file}"),
        _ => "all".to_string(),
    }
}

/// One line for each finding, such as `0:3 high SOURCE-TRUSTED` or
/// `0:2 medium CONTRADICTION -> 0:1`. `all` means all files.
pub fn check_files(files: &[ConfigFile<'_>], setup: Setup) -> Vec<String> {
    let findings: Findings<256> = audit(files, setup);
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().strip_prefix("PKG-").unwrap();
            let related = finding
                .related
                .map(|related| format!(" -> {}", place(related)))
                .unwrap_or_default();
            format!("{} {} {code}{related}", place(finding.place), finding.severity)
        })
        .collect()
}

pub fn check_opkg(variant: OpkgVariant, coverage: Coverage, text: &str) -> Vec<String> {
    let file = ConfigFile::new(Format::OpkgConf, "/etc/opkg.conf", text.as_bytes());
    check_files(&[file], Setup::new(coverage, variant))
}

/// The only file of its package manager.
pub fn check_one(format: Format, text: &str) -> Vec<String> {
    check_files(&[ConfigFile::new(format, "", text.as_bytes())], ALL)
}

/// `apt.conf` with a good source.
pub fn check_apt_conf(text: &str) -> Vec<String> {
    let files = [
        ConfigFile::new(Format::AptConf, "", text.as_bytes()),
        ConfigFile::new(Format::AptList, "", GOOD_LIST.as_bytes()),
    ];
    check_files(&files, ALL)
}

/// The configuration of apk with a good source.
pub fn check_apk_config(text: &str) -> Vec<String> {
    let files = [
        ConfigFile::new(Format::ApkConfig, "", text.as_bytes()),
        ConfigFile::new(Format::ApkRepositories, "", GOOD_REPOSITORY.as_bytes()),
    ];
    check_files(&files, ALL)
}
