//! `timesyncd.conf`, BusyBox and key files.

mod common;

use common::{check_alone, list, texts};
use embedded_sec_time_sync_config_audit::{audit_keys, Findings, Policy, Program, Version};

const fn timesyncd() -> Policy {
    Policy::new(Program::Timesyncd)
        .with_version(Version::new(257, 0, 0))
        .with_all_files()
}

/// What `timesyncd` always has, with a server in line 2.
const TIMESYNCD_FINDINGS: [&str; 4] = [
    "low TSC-FEW-SOURCES 0:2",
    "medium TSC-NO-AUTH 0:2",
    "info TSC-NETWORK-SERVERS -",
    "medium TSC-STEP-ANYTIME -",
];

#[test]
fn servers_of_timesyncd() {
    for text in [
        "[Time]\nNTP=a.example b.example\n",
        "[Time]\nFallbackNTP = a.example\n",
        "[Time]\nNTP=a.example\nFallbackNTP=\n",
    ] {
        assert_eq!(list(&[text], timesyncd()), TIMESYNCD_FINDINGS, "{text}");
    }
    check_alone(
        timesyncd(),
        &[
            // An empty value clears the list.
            (
                "[Time]\nNTP=a.example\nNTP=\nFallbackNTP=\n",
                &[
                    "low TSC-NO-SOURCE 0:4",
                    "low TSC-FEW-SOURCES -",
                    "medium TSC-NO-AUTH -",
                    "info TSC-NETWORK-SERVERS -",
                    "medium TSC-STEP-ANYTIME -",
                ],
            ),
            (
                "[Time]\nNTP=a.example\nNTP=\n",
                &[
                    "info TSC-VENDOR-SERVERS -",
                    "low TSC-FEW-SOURCES -",
                    "medium TSC-NO-AUTH -",
                    "info TSC-NETWORK-SERVERS -",
                    "medium TSC-STEP-ANYTIME -",
                ],
            ),
            // The value is in line 4.
            (
                "[Time]\nNTP=\\\n# comment\na.example\n",
                &[
                    "low TSC-FEW-SOURCES 0:4",
                    "medium TSC-NO-AUTH 0:4",
                    "info TSC-NETWORK-SERVERS -",
                    "medium TSC-STEP-ANYTIME -",
                ],
            ),
        ],
    );
}

#[test]
fn settings_of_timesyncd() {
    let cases: &[(&str, &[&str])] = &[
        ("RootDistanceMaxSec=10\n", &["low TSC-ROOT-DISTANCE 0:3"]),
        ("RootDistanceMaxSec=5s\n", &[]),
        (
            "RootDistanceMaxSec=infinity\n",
            &["low TSC-ROOT-DISTANCE 0:3"],
        ),
        ("RootDistanceMaxSec=\n", &["medium TSC-VALUE-MALFORMED 0:3"]),
        (
            "RootDistanceMaxSec=10\nRootDistanceMaxSec=1\n",
            &["low TSC-OPTION-REPEATED 0:4"],
        ),
        (
            "RootDistanceMaxSec=1\\\n0\n",
            &["medium TSC-VALUE-MALFORMED 0:4"],
        ),
        (
            "PollIntervalMinSec=5\n",
            &["medium TSC-VALUE-MALFORMED 0:3"],
        ),
        (
            "PollIntervalMaxSec=32s\n",
            &["medium TSC-VALUE-MALFORMED 0:3"],
        ),
        (
            "ConnectionRetrySec=100ms\n",
            &["medium TSC-VALUE-MALFORMED 0:3"],
        ),
        ("Nonsense=1\n", &["medium TSC-OPTION-UNKNOWN 0:3"]),
        ("ntp=c.example\n", &["medium TSC-OPTION-UNKNOWN 0:3"]),
        ("server=c.example\n", &["medium TSC-OPTION-FOREIGN 0:3"]),
        // The second line belongs to the first.
        (
            "Nonsense=1\\\nNTP=c.example\n",
            &["medium TSC-OPTION-UNKNOWN 0:3"],
        ),
        ("NTP=c.example # main\n", &["medium TSC-WORD-UNKNOWN 0:3"]),
        ("NTP\n", &["medium TSC-VALUE-MALFORMED 0:3"]),
        (
            "[Other]\nNTP=c.example\n",
            &[
                "medium TSC-WRONG-SECTION 0:3",
                "medium TSC-WRONG-SECTION 0:4",
            ],
        ),
    ];
    for (line, expected) in cases {
        let text = format!("[Time]\nNTP=a.example\n{line}");
        let mut findings = list(&[&text], timesyncd());
        findings.retain(|finding| !TIMESYNCD_FINDINGS.contains(&finding.as_str()));
        assert_eq!(findings, *expected, "{line}");
    }

    let old = Policy::new(Program::Timesyncd).with_version(Version::new(249, 0, 0));
    let findings = list(&["[Time]\nNTP=a.example\nSaveIntervalSec=1min\n"], old);
    assert_eq!(findings.first().map(String::as_str), Some("medium TSC-OPTION-VERSION 0:3"));
    assert_eq!(findings.last().map(String::as_str), Some("info TSC-DROP-INS -"));
    assert_eq!(findings.len(), 6);
}

#[test]
fn arguments_of_busybox() {
    check_alone(
        Policy::new(Program::BusyboxNtpd),
        &[
            (
                "-n\n-p\na.example\n",
                &[
                    "low TSC-FEW-SOURCES 0:3",
                    "medium TSC-NO-AUTH 0:3",
                    "info TSC-STEP-UNDOCUMENTED -",
                ],
            ),
            (
                "-nqpa.example\n-l\n",
                &[
                    "low TSC-FEW-SOURCES 0:1",
                    "medium TSC-NO-AUTH 0:1",
                    "medium TSC-SERVER-OPEN 0:2",
                    "info TSC-STEP-UNDOCUMENTED -",
                ],
            ),
            (
                "-p\nkeyno:5:a.example\n-k\n/etc/ntp.keys\n",
                &["low TSC-FEW-SOURCES 0:2", "info TSC-STEP-UNDOCUMENTED -"],
            ),
            (
                "-p\nkeyno:5:a.example\n",
                &[
                    "low TSC-FEW-SOURCES 0:2",
                    "medium TSC-KEY-UNUSABLE 0:2",
                    "info TSC-STEP-UNDOCUMENTED -",
                ],
            ),
            (
                "-p\nkeyno:x:a.example\n",
                &[
                    "medium TSC-VALUE-MALFORMED 0:2",
                    "low TSC-FEW-SOURCES 0:2",
                    "medium TSC-NO-AUTH 0:2",
                    "info TSC-STEP-UNDOCUMENTED -",
                ],
            ),
            (
                "-w\n-S\n/tmp/a\n-Iwan0\n-p\na.example\n",
                &[
                    "info TSC-PROGRAM 0:3",
                    "high TSC-FILE-REPLACEABLE 0:3",
                    "low TSC-FEW-SOURCES 0:6",
                    "medium TSC-NO-AUTH 0:6",
                    "medium TSC-SERVER-OPEN 0:4",
                    "low TSC-CLOCK-NOT-SET 0:1",
                ],
            ),
            (
                "-z\nntpd\n-p\n",
                &[
                    "medium TSC-OPTION-UNKNOWN 0:1",
                    "medium TSC-WORD-UNKNOWN 0:2",
                    "medium TSC-VALUE-MISSING 0:3",
                    "high TSC-INCLUDE -",
                    "medium TSC-NO-SOURCE -",
                    "info TSC-STEP-UNDOCUMENTED -",
                ],
            ),
        ],
    );
}

#[test]
fn file_of_busybox() {
    let policy = Policy::new(Program::BusyboxNtpd);
    let file = "# time\nserver a.example\nserver b.example iburst\ndriftfile /a\n";
    assert_eq!(
        list(&["-n\n", file], policy),
        [
            "medium TSC-WORD-UNKNOWN 1:3",
            "medium TSC-NO-EFFECT 1:4",
            "low TSC-FEW-SOURCES 1:2",
            "medium TSC-NO-AUTH 1:2",
            "info TSC-STEP-UNDOCUMENTED -",
        ]
    );
    // With `-p`, the file is not read.
    assert_eq!(
        list(&["-pc.example\n", file], policy),
        [
            "low TSC-NO-EFFECT 1:2",
            "low TSC-FEW-SOURCES 0:1",
            "medium TSC-NO-AUTH 0:1",
            "info TSC-STEP-UNDOCUMENTED -",
        ]
    );
}

fn keys(text: &str, program: Program) -> Vec<String> {
    let findings: Findings<16> = audit_keys(text.as_bytes(), &Policy::new(program));
    texts(&findings)
}

#[test]
fn key_files() {
    let text = "1 abcdefghijklmnop
2 SHA1 HEX:00112233445566778899AABBCCDDEEFF
3 AES128 HEX:0011
4 SHA256 abcdefghijkl
5 OTHER abcdefghijklmnop
x
0 SHA256 abcdefghijklmnop
8 SHA256 HEX:001
9 SHA256 abcdefghijklmnop more
10 SHA256 abc
";
    assert_eq!(
        keys(text, Program::Chrony),
        [
            // An AES128 key has 16 bytes, not 2.
            "medium TSC-KEY-MALFORMED 0:3",
            "medium TSC-KEY-TYPE 0:5",
            "medium TSC-KEY-MD5 0:1",
            "low TSC-KEY-SHA1 0:2",
            "medium TSC-KEY-SHORT 0:10",
            "low TSC-KEY-SHORT 0:4",
        ]
    );
    let aes = "1 AES128 abcdefghijklmnop\n2 AES256 HEX:00112233445566778899AABBCCDDEEFF\n";
    assert_eq!(keys(aes, Program::Chrony), ["medium TSC-KEY-MALFORMED 0:2"]);
    // The names of the types are not the same everywhere.
    let aes = "1 AES-128 abcdefghijklmnop\n";
    assert!(keys(aes, Program::Ntpsec).is_empty());
    assert_eq!(keys(aes, Program::Ntpd), ["medium TSC-KEY-TYPE 0:1"]);
    assert_eq!(keys(aes, Program::Chrony), ["medium TSC-KEY-TYPE 0:1"]);

    let text = "1 MD5 abcdefghijklmnop # comment
2 SHA256 00112233445566778899AABBCCDDEEFF00112233 192.0.2.1
70000 SHA256 abcdefghijklmnop
3 abcdefghijklmnop
";
    assert_eq!(
        keys(text, Program::Ntpd),
        ["medium TSC-KEY-MALFORMED 0:3", "medium TSC-KEY-MD5 0:1"]
    );
    // NTPsec does not document addresses after the key.
    assert_eq!(
        keys(text, Program::Ntpsec),
        ["medium TSC-KEY-MALFORMED 0:2", "medium TSC-KEY-MD5 0:1"]
    );
    assert_eq!(keys(text, Program::Timesyncd), ["high TSC-KEYS-FOREIGN -"]);
    assert_eq!(keys("", Program::Chrony), ["low TSC-FILE-EMPTY 0:1"]);
}
