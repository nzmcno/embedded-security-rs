//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_dnsmasq_config_audit::{audit, Findings, Policy, Version};

/// A quiet DNS server that listens everywhere. The server is in line 5.
pub const OPEN: &str = "\
stop-dns-rebind
domain-needed
bogus-priv
no-resolv
server=192.0.2.53
";

/// The same, for the inner network only.
pub const LAN: &str = "\
stop-dns-rebind
domain-needed
bogus-priv
no-resolv
server=192.0.2.53
interface=br-lan
";

/// `LAN` without the server.
pub const NO_SERVER: &str = "\
stop-dns-rebind
domain-needed
bogus-priv
no-resolv
interface=br-lan
";

/// Every base has these two findings, or the first of them.
const COMMON: [&str; 2] = ["info DMQ-DNSSEC-OFF -", "info DMQ-SERVER-ALL 0:5"];

pub const POLICY: Policy<'static> =
    Policy::new(&["wan0"], &["br-lan", "192.168.1.1"]).with_version(Version::new(2, 93));

pub fn run(files: &[&str], policy: &Policy<'_>) -> Findings<64> {
    let files: Vec<&[u8]> = files.iter().map(|text| text.as_bytes()).collect();
    let findings = audit(&files, policy);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// For example `high DMQ-DNS-OUTSIDE 1:2`: severity, code, index of the file and
/// line. `-` if there is no place.
pub fn list(files: &[&str], policy: &Policy<'_>) -> Vec<String> {
    run(files, policy)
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

/// Audits each text as the second file after `base` and compares the findings,
/// without those of the base.
#[track_caller]
pub fn check(base: &str, policy: &Policy<'_>, cases: &[(&str, &[&str])]) {
    for (text, expected) in cases {
        let mut findings = list(&[base, text], policy);
        findings.retain(|finding| !COMMON.contains(&finding.as_str()));
        assert_eq!(findings, *expected, "{text}");
    }
}
