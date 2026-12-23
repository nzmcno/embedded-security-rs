//! Audits a source of apt and the options for all sources.
//!
//! A real program reads all files below `/etc/apt` from the image.

use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, Findings, Format, OpkgVariant, Setup, Severity,
};

const SOURCES: &str = "\
deb [signed-by=/usr/share/keyrings/own.gpg] http://packages.example.org/debian stable main
deb [trusted=yes] https://packages.example.org/own ./
";

const OPTIONS: &str = "\
Acquire::https::Verify-Peer \"false\";
";

fn main() {
    let files = [
        ConfigFile::new(Format::AptList, "/etc/apt/sources.list", SOURCES.as_bytes()),
        ConfigFile::new(Format::AptConf, "/etc/apt/apt.conf.d/50own", OPTIONS.as_bytes()),
    ];
    let setup = Setup::new(Coverage::AllFiles, OpkgVariant::Unknown);
    let findings: Findings<64> = audit(&files, setup);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found in these files",
    };
    println!("{verdict}");
}
