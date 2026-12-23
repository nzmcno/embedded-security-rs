//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_time_sync_config_audit::{audit, Findings, Policy, Program, Version};

/// A `chrony.conf` without any finding.
pub const CHRONY: &str = "\
server a.example iburst nts
server b.example iburst nts
server c.example iburst nts
server d.example iburst nts
minsources 2
makestep 1 3
maxchange 1000 1 2
user chrony
";

/// Authenticated sources for ntpd, without restrictions.
pub const NTP_SOURCES: &str = "\
tos minsane 2
keys /etc/ntp.keys
trustedkey 1 2 3 4
server a.example iburst key 1
server b.example iburst key 2
server c.example iburst key 3
server d.example iburst key 4
";

/// The same with the usual restrictions, in lines 8 to 10.
pub const NTP: &str = "\
tos minsane 2
keys /etc/ntp.keys
trustedkey 1 2 3 4
server a.example iburst key 1
server b.example iburst key 2
server c.example iburst key 3
server d.example iburst key 4
restrict default kod limited nomodify notrap nopeer noquery
restrict 127.0.0.1
restrict ::1
";

/// The only finding for `NTP`.
pub const NTP_FINDING: &str = "low TSC-SERVER-OPEN 0:8";

pub const fn chrony() -> Policy {
    Policy::new(Program::Chrony).with_version(Version::new(4, 9, 0))
}

pub fn run(files: &[&str], policy: Policy) -> Findings<64> {
    let files: Vec<&[u8]> = files.iter().map(|text| text.as_bytes()).collect();
    let findings = audit(&files, &policy);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// For example `high TSC-INCLUDE 1:2`: severity, code, index of the file and line.
/// `-` if there is no place.
pub fn list(files: &[&str], policy: Policy) -> Vec<String> {
    texts(&run(files, policy))
}

pub fn texts<const N: usize>(findings: &Findings<N>) -> Vec<String> {
    findings
        .iter()
        .map(|finding| {
            let place = match finding.place {
                Some(place) => format!("{}:{}", place.file, place.line),
                None => String::from("-"),
            };
            format!("{} {} {place}", finding.severity, finding.kind.code())
        })
        .collect()
}

/// Audits each text as the second file after `base` and compares the findings.
#[track_caller]
pub fn check(base: &str, policy: Policy, cases: &[(&str, &[&str])]) {
    for (text, expected) in cases {
        let mut findings = list(&[base, text], policy);
        if base == NTP {
            findings.retain(|finding| finding != NTP_FINDING);
        }
        assert_eq!(findings, *expected, "{text}");
    }
}

/// Audits each text alone.
#[track_caller]
pub fn check_alone(policy: Policy, cases: &[(&str, &[&str])]) {
    for (text, expected) in cases {
        assert_eq!(list(&[text], policy), *expected, "{text}");
    }
}
