//! Audits a `main.conf` with an open device and a refused value.
//!
//! A real program reads the text from the image.

use embedded_sec_bluez_config_audit::{audit, BluezVersion, ConfigFile, Findings, Severity};

const TEXT: &str = "[General]
DiscoverableTimeout = 0
JustWorksRepairing = always
SecureConnections = only # no old devices
";

fn main() {
    let version = Some(BluezVersion::new(5, 72));
    let findings: Findings<32> = audit(ConfigFile::Main, TEXT.as_bytes(), version);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found in this file",
    };
    println!("{verdict}");
}
