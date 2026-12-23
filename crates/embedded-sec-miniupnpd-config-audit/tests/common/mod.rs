//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_miniupnpd_config_audit::{audit, Findings, Setup, Version};

/// Settings that give only `info UPD-IPV6-NO-RULES -` with [`setup`]. Five lines.
pub const QUIET: &str = "\
ext_ifname=wan0
listening_ip=br-lan
secure_mode=yes
clean_ruleset_interval=600
uuid=0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b
";

/// The only rule. It denies everything and gives no finding.
pub const DENY: &str = "deny 0-65535 0.0.0.0/0 0-65535\n";

pub const fn version(major: u8, minor: u8, patch: u32) -> Setup<'static> {
    Setup::unknown().with_version(Version::new(major, minor, patch))
}

/// A version without known weaknesses, in which `secure_mode` is on by default.
pub const fn setup() -> Setup<'static> {
    version(2, 3, 14)
}

pub fn run(text: &str, setup: &Setup<'_>) -> Findings<128> {
    let findings = audit(text.as_bytes(), setup);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// For example `high UPD-THIRD-PARTY 9`: severity, code and line. `-` if there is no
/// line. `<3` stands for the other line, if there is one.
pub fn list(text: &str, setup: &Setup<'_>) -> Vec<String> {
    run(text, setup)
        .iter()
        .map(|finding| {
            let line = match finding.line {
                Some(line) => line.to_string(),
                None => String::from("-"),
            };
            let related = match finding.related {
                Some(line) => format!(" <{line}"),
                None => String::new(),
            };
            format!("{} {} {line}{related}", finding.severity, finding.kind.code())
        })
        .collect()
}

/// A text and its findings.
pub type Case<'a> = (&'a str, &'a [&'a str]);

/// Settings behind [`QUIET`] and before [`DENY`]. They begin in line 6. The finding
/// about IPv6 is left out.
#[track_caller]
pub fn check_settings(setup: &Setup<'_>, cases: &[Case<'_>]) {
    for (text, expected) in cases {
        let mut found = list(&format!("{QUIET}{text}\n{DENY}"), setup);
        found.retain(|finding| finding != "info UPD-IPV6-NO-RULES -");
        assert_eq!(found, *expected, "{text}");
    }
}

/// Rules behind [`QUIET`]. They begin in line 6. The finding about IPv6 is left out.
#[track_caller]
pub fn check_rules(setup: &Setup<'_>, cases: &[Case<'_>]) {
    for (text, expected) in cases {
        let mut found = list(&format!("{QUIET}{text}\n"), setup);
        found.retain(|finding| finding != "info UPD-IPV6-NO-RULES -");
        assert_eq!(found, *expected, "{text}");
    }
}
