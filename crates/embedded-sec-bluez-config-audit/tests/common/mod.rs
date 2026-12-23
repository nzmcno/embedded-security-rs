//! A `main.conf` with nothing to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_bluez_config_audit::{audit, BluezVersion, ConfigFile, Findings};

/// Nine lines without a finding for 5.88.
pub const QUIET: &str = "[General]
PairableTimeout=60
ControllerMode=le
Privacy=device
SecureConnections=only
[GATT]
KeySize=16
[Policy]
AutoEnable=false
";

/// What the defaults of 5.88 give.
pub const MAIN_DEFAULTS: &str = "low PAIRABLE-UNLIMITED 0, \
     info SECURE-CONNECTIONS-OPTIONAL 0, info BOTH-TRANSPORTS 0, info FIXED-ADDRESS 0, \
     info SHORT-KEYS-ALLOWED 0, info POWERED-AT-START 0";

/// Severity, code without `BLUEZ-`, and line of each finding, line 0 if there is
/// none. `>` precedes the related line.
pub fn short<const N: usize>(findings: &Findings<N>) -> String {
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("BLUEZ-");
            let mut text = format!("{} {code} {}", finding.severity, finding.line.unwrap_or(0));
            if let Some(related) = finding.related {
                text += &format!(">{related}");
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of a text. `minor` is the number behind `5.`, or `None` if unknown.
pub fn check(file: ConfigFile, minor: Option<u8>, text: &str) -> String {
    let version = minor.map(|minor| BluezVersion::new(5, minor));
    let findings: Findings<64> = audit(file, text.as_bytes(), version);
    assert_eq!(findings.dropped(), 0);
    short(&findings)
}

/// `main.conf` of 5.88 with these lines after [`QUIET`]. They start in line 10.
pub fn after(lines: &str) -> String {
    check(ConfigFile::Main, Some(88), &format!("{QUIET}{lines}\n"))
}

/// `main.conf` of 5.88 with one line of [`QUIET`] replaced.
pub fn instead(old: &str, new: &str) -> String {
    assert!(QUIET.contains(old));
    check(ConfigFile::Main, Some(88), &QUIET.replace(old, new))
}

/// `input.conf` with one line below `[General]`, which is line 2.
pub fn input(minor: Option<u8>, line: &str) -> String {
    check(ConfigFile::Input, minor, &format!("[General]\n{line}\n"))
}
