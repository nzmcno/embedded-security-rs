//! Characters, names and values.

mod common;

use common::{check, list, run, LAN, POLICY};
use embedded_sec_dnsmasq_config_audit::{audit, FindingKind, Policy, Severity, Version};

#[test]
fn lines_and_characters() {
    check(
        LAN,
        &POLICY,
        &[
            ("no-ping", &[]),
            ("  no-ping   # comment", &[]),
            ("# nothing\n\n", &["low DMQ-FILE-EMPTY 1:1"]),
            ("", &["low DMQ-FILE-EMPTY 1:1"]),
            ("no-ping\r\nno-poll\r\n", &["low DMQ-CARRIAGE-RETURN 1:1"]),
            ("\u{FEFF}no-ping", &["medium DMQ-BYTE-ORDER-MARK 1:1"]),
            (
                "\u{202E}no-ping",
                &["medium DMQ-OPTION-UNKNOWN 1:1", "medium DMQ-MISLEADING-CHAR 1:1"],
            ),
            ("no-ping\n# a\0", &["high DMQ-NUL-BYTE 1:2"]),
            ("\0n\0o", &["high DMQ-UTF16 1:1"]),
            ("dhcp-leasefile=\"/a", &["medium DMQ-QUOTE-OPEN 1:1"]),
            ("dhcp-leasefile=\"/a\\q\"", &["low DMQ-ESCAPE-UNKNOWN 1:1"]),
        ],
    );
}

#[test]
fn names_and_values() {
    check(
        LAN,
        &POLICY,
        &[
            ("no-such-option=1", &["medium DMQ-OPTION-UNKNOWN 1:1"]),
            ("Interface=br-lan", &["medium DMQ-OPTION-UNKNOWN 1:1"]),
            ("interface br-lan", &["medium DMQ-OPTION-UNKNOWN 1:1"]),
            ("--no-ping", &["medium DMQ-OPTION-DASHES 1:1"]),
            ("-p 0", &["medium DMQ-OPTION-DASHES 1:1"]),
            ("help", &["medium DMQ-OPTION-COMMAND 1:1"]),
            // Without a value, it does not open anything.
            ("listen-address=", &["medium DMQ-VALUE-MISSING 1:1"]),
            ("dhcp-range", &["medium DMQ-VALUE-MISSING 1:1"]),
            ("conf-file=\npid-file=", &[]),
            ("no-ping=yes", &["medium DMQ-VALUE-UNEXPECTED 1:1"]),
            ("cache-size=many", &["medium DMQ-VALUE-MALFORMED 1:1"]),
            ("user=a\nuser=b", &["medium DMQ-OPTION-REPEATED 1:2"]),
            ("no-ping\nno-ping", &[]),
        ],
    );
}

#[test]
fn versions() {
    let old = POLICY.with_version(Version::new(2, 85));
    check(LAN, &old, &[("no-ping\nfilter-A", &["medium DMQ-OPTION-VERSION 1:2"])]);
    let unknown = Policy::new(&["wan0"], &["br-lan"]);
    check(
        LAN,
        &unknown,
        &[
            ("filter-A\nfilter-AAAA", &["info DMQ-OPTION-VERSION 1:1"]),
            ("dhcp-rapid-commit", &[]),
        ],
    );
}

#[test]
fn settings_without_effect() {
    check(
        LAN,
        &POLICY,
        &[
            ("trust-anchor=.", &["medium DMQ-NO-EFFECT 1:1"]),
            ("dnssec-check-unsigned", &["medium DMQ-NO-EFFECT 1:1"]),
            ("tftp-secure\ntftp-root=/", &["low DMQ-NO-EFFECT 1:2", "low DMQ-NO-EFFECT 1:1"]),
            ("dhcp-authoritative", &["low DMQ-NO-EFFECT 1:1"]),
            ("dhcp-scriptuser=nobody", &["low DMQ-NO-EFFECT 1:1"]),
            ("auth-zone=a.example", &["low DMQ-NO-EFFECT 1:1"]),
        ],
    );
    let findings = list(&["interface=br-lan\nrebind-localhost-ok"], &POLICY);
    assert!(findings.contains(&String::from("low DMQ-NO-EFFECT 0:2")));
}

#[test]
fn nothing_supplied() {
    let findings = audit::<4>(&[], &POLICY);
    assert_eq!(findings.contains(FindingKind::NothingSupplied), Some(true));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}

#[test]
fn findings_name_the_option_and_the_other_line() {
    let findings = run(&[LAN, "user=a\nuser=b\nuser=c"], &POLICY);
    let texts: Vec<String> = findings
        .iter()
        .filter(|finding| finding.kind == FindingKind::OptionRepeated)
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        texts,
        [
            "[medium] DMQ-OPTION-REPEATED: file 1, line 2: user: option is set again, \
             which value counts is not documented (see file 1, line 1)",
            "[medium] DMQ-OPTION-REPEATED: file 1, line 3: user: option is set again, \
             which value counts is not documented (see file 1, line 1)",
        ]
    );
}
