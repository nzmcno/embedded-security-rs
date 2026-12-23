//! A configuration with little to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_rauc_config_audit::{audit_config, Findings, RaucVersion};

/// With 1.15.2 there are two findings, both Info: the revocation list that is
/// needed, and streaming. The empty lines 7, 12, 17 and 22 are places for tests.
pub const QUIET: &str = "[system]
compatible=example-board
bootloader=uboot
bundle-formats=verity
data-directory=/data/rauc
min-bundle-version=2.0

[keyring]
path=ca.cert.pem
check-crl=true
check-purpose=codesign

[slot.rootfs.0]
device=/dev/mmcblk0p2
type=ext4
bootname=A

[slot.rootfs.1]
device=/dev/mmcblk0p3
type=ext4
bootname=B
";

pub const fn version(minor: u8, patch: u8) -> Option<RaucVersion> {
    Some(RaucVersion::new(1, minor, patch))
}

/// [`QUIET`] with some lines replaced. Lines count from 1.
pub fn at(edits: &[(usize, &str)]) -> String {
    let mut lines: Vec<&str> = QUIET.split('\n').collect();
    for (number, line) in edits {
        lines[*number - 1] = *line;
    }
    lines.join("\n")
}

/// Severity, code without `RAUC-`, and line of each finding, line 0 if there is
/// none.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    assert_eq!(findings.dropped(), 0);
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("RAUC-");
            format!("{} {code} {}", finding.severity, finding.line.unwrap_or(0))
        })
        .collect();
    texts.join(", ")
}

/// All findings of a configuration.
pub fn found_for(text: &str, version: Option<RaucVersion>) -> String {
    let findings: Findings<64> = audit_config(text.as_bytes(), version);
    found(&findings)
}

/// Findings of [`QUIET`] with some lines replaced, for the newest version, without
/// the two that it always has.
pub fn found_at(edits: &[(usize, &str)]) -> String {
    let texts = found_for(&at(edits), Some(RaucVersion::NEWEST_COMPARED));
    let texts: Vec<&str> = texts
        .split(", ")
        .filter(|text| {
            !text.starts_with("info REVOCATION-LIST-NEEDED") && *text != "info STREAMING 0"
        })
        .collect();
    texts.join(", ")
}

/// The same with lines at the end, from line 22 on.
pub fn found_after(lines: &str) -> String {
    found_at(&[(22, lines)])
}
