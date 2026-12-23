//! Characters, names and versions.

mod common;

use common::{check, check_alone, chrony, list, CHRONY};
use embedded_sec_time_sync_config_audit::{audit, FindingKind, Findings, Severity, Version};

#[test]
fn no_text() {
    assert_eq!(list(&[], chrony()), ["high TSC-NO-FILE -"]);
}

#[test]
fn characters() {
    check(
        CHRONY,
        chrony(),
        &[
            ("maxdistance 1\r\n", &["low TSC-CARRIAGE-RETURN 1:1"]),
            (
                "\u{FEFF}maxdistance 1\n",
                &["medium TSC-BYTE-ORDER-MARK 1:1"],
            ),
            ("m\0a\0", &["high TSC-UTF16 1:1"]),
            (
                "maxdistance 1\nmax\0distance 9\n",
                &["high TSC-NUL-BYTE 1:2"],
            ),
            (
                "maxdistance 1\u{200B}\n",
                &[
                    "medium TSC-MISLEADING-CHAR 1:1",
                    "medium TSC-VALUE-MALFORMED 1:1",
                ],
            ),
            ("  ! only\n%\n", &["low TSC-FILE-EMPTY 1:1"]),
        ],
    );
}

#[test]
fn names() {
    check(
        CHRONY,
        chrony(),
        &[
            ("MaxDistance 1\n", &[]),
            ("nonsense 1\n", &["medium TSC-OPTION-UNKNOWN 1:1"]),
            ("tinker panic 0\n", &["medium TSC-OPTION-FOREIGN 1:1"]),
            ("maxdistance\n", &["medium TSC-VALUE-MISSING 1:1"]),
            ("noclientlog now\n", &["medium TSC-WORD-UNKNOWN 1:1"]),
        ],
    );
}

#[test]
fn secrets_in_the_text() {
    // Split, so that nobody mistakes it for a key.
    let header = concat!("# -----BEGIN ", "PRIVATE KEY-----\n");
    check(
        CHRONY,
        chrony(),
        &[
            ("7 SHA1 abcdefghij\n", &["medium TSC-SECRET-IN-TEXT 1:1"]),
            (
                header,
                &["low TSC-FILE-EMPTY 1:1", "medium TSC-SECRET-IN-TEXT 1:1"],
            ),
        ],
    );
}

#[test]
fn versions() {
    let first = |version| {
        let findings = list(&[CHRONY], chrony().with_version(version));
        findings.first().cloned().unwrap_or_default()
    };
    assert_eq!(first(Version::new(3, 4, 0)), "medium TSC-VERSION-OLD -");
    assert_eq!(first(Version::new(5, 0, 0)), "info TSC-VERSION-NEW -");
    assert_eq!(first(Version::new(4, 9, 1)), "");

    let text = "server a.example\nopencommands\nuser chrony\nmaxchange 1 1 1\nmakestep 1 1\n";
    for (version, expected) in [
        (Version::new(4, 6, 0), true),
        (Version::new(4, 7, 0), false),
    ] {
        let findings = list(&[text], chrony().with_version(version));
        let finding = String::from("medium TSC-OPTION-VERSION 0:2");
        assert_eq!(findings.contains(&finding), expected);
    }
}

#[test]
fn repeated_settings() {
    let twice: &[(&str, &[&str])] = &[(
        "maxdistance 16\nmaxdistance 1\n",
        &["low TSC-OPTION-REPEATED 1:2"],
    )];
    check(CHRONY, chrony(), twice);

    let findings: Findings<16> = audit(&[b"port 0\nport 123\n"], &chrony());
    let repeated = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::OptionRepeated);
    let related = repeated.and_then(|finding| finding.related);
    assert_eq!(related.map(|place| place.line), Some(1));
}

#[test]
fn a_full_list() {
    let findings = audit::<1>(&[b"server a.example\nallow\n"], &chrony());
    // Few sources come first.
    assert_eq!(findings.len(), 1);
    assert_eq!(findings.contains(FindingKind::FewSources), Some(true));
    assert_eq!(findings.contains(FindingKind::ServerOpen), None);
    assert_eq!(findings.highest_severity(), Some(Severity::Medium));
    // No authentication, no step, no limit, open server, user.
    assert_eq!(findings.dropped(), 5);
}

#[test]
fn an_empty_text() {
    check_alone(
        chrony(),
        &[(
            "\n\n",
            &[
                "low TSC-FILE-EMPTY 0:1",
                "medium TSC-NO-SOURCE -",
                "low TSC-NO-STEP -",
                "info TSC-NO-LIMIT -",
                "info TSC-USER-NOT-SET -",
            ],
        )],
    );
}
