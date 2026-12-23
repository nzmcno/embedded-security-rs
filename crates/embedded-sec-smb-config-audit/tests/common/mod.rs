//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_smb_config_audit::{audit, Findings, Policy, Program, Version};

/// Settings for `[global]` that give no finding with [`POLICY`]. Five lines.
pub const QUIET: &str = "\
smb encrypt = required
restrict anonymous = 2
disable netbios = yes
interfaces = lo br-lan
bind interfaces only = yes
";

/// A share that gives no finding. Three lines.
pub const SHARE: &str = "\
[data]
path = /srv/data
valid users = alice
";

pub const fn samba(major: u8, minor: u8, patch: u8) -> Policy<'static> {
    policy(Program::Samba(Some(Version::new(major, minor, patch))))
}

pub const fn ksmbd(major: u8, minor: u8, patch: u8) -> Policy<'static> {
    policy(Program::Ksmbd(Some(Version::new(major, minor, patch))))
}

pub const fn policy(program: Program) -> Policy<'static> {
    Policy::new(program, &["wan0"], &["br-lan", "192.168.1.1"])
}

pub const POLICY: Policy<'static> = samba(4, 20, 0);

pub fn run(text: &str, policy: &Policy<'_>) -> Findings<128> {
    let findings = audit(text.as_bytes(), policy);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// For example `high SMB-GUEST-WRITE 9`: severity, code and line. `-` if there is no
/// line.
pub fn list(text: &str, policy: &Policy<'_>) -> Vec<String> {
    run(text, policy)
        .iter()
        .map(|finding| {
            let line = match finding.line {
                Some(line) => line.to_string(),
                None => String::from("-"),
            };
            format!("{} {} {line}", finding.severity, finding.kind.code())
        })
        .collect()
}

/// A text and its findings.
pub type Case<'a> = (&'a str, &'a [&'a str]);

/// Puts each text between two others and compares the findings.
#[track_caller]
pub fn check(before: &str, after: &str, policy: &Policy<'_>, cases: &[Case<'_>]) {
    for (text, expected) in cases {
        let whole = format!("{before}{text}\n{after}");
        assert_eq!(list(&whole, policy), *expected, "{text}");
    }
}

/// Texts in `[global]`. They begin in line 7.
#[track_caller]
pub fn check_global(policy: &Policy<'_>, cases: &[Case<'_>]) {
    check(&format!("[global]\n{QUIET}"), SHARE, policy, cases);
}

/// Texts in the share `[data]`. The header is line 7, the text begins in line 10.
#[track_caller]
pub fn check_share(policy: &Policy<'_>, cases: &[Case<'_>]) {
    check(&format!("[global]\n{QUIET}{SHARE}"), "", policy, cases);
}
