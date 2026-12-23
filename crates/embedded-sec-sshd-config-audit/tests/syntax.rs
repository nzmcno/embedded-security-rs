//! Lines, arguments, versions and the two kinds of input.

mod common;

use common::{after, audit_file, before, found, found_in, version, QUIET};
use embedded_sec_sshd_config_audit::{audit, FindingKind, Findings, Input, Keyword, Severity};

fn audit_dump(text: &str) -> Findings<64> {
    audit(text.as_bytes(), Input::Effective, None)
}

#[test]
fn nothing_but_defaults() {
    let findings = audit_file(QUIET, version(10, 6));
    assert_eq!(found(&findings), "info DEFAULTS-ASSUMED 0");
    // 15 steady defaults and 5 lists.
    assert_eq!(findings.iter().next().map(|finding| finding.count), Some(20));
}

#[test]
fn encodings() {
    for text in [b"\xFF\xFEP\0o\0", b"\xFE\xFF\0P\0o"] {
        let findings: Findings<8> = audit(text, Input::File, None);
        assert_eq!(found(&findings), "high UTF16 0");
    }
    assert_eq!(found_in(&format!("\u{FEFF}{QUIET}")), "high BYTE-ORDER-MARK 1");
    // sshd would join the comment and the line after it, so nothing is evaluated.
    let findings = audit_file("Port 22\n# comment\0\nPasswordAuthentication no\n", None);
    assert_eq!(found(&findings), "high NUL-BYTE 2");
    assert_eq!(found(&audit_dump("p\0o\0r\0t\0")), "high NUL-BYTE 1");
    assert_eq!(found_in(&QUIET.replace('\n', "\r\n")), "");
    // Only the last line lacks a line feed.
    assert_eq!(found_in(QUIET.trim_end()), "");
}

#[test]
fn lines_and_arguments() {
    for (line, expected) in [
        ("# comment", ""),
        ("Port 22 # comment", ""),
        ("port = \"22\"", ""),
        ("\"Port 22", "medium LINE-IGNORED 1"),
        ("==Port 22", "medium LINE-IGNORED 1"),
        ("Prot 22", "medium KEYWORD-UNKNOWN 1"),
        ("# a\x1b[2K", "medium MISLEADING-CHAR 1"),
        ("Port", "high ARGUMENT-MISSING 1"),
        ("Port # 22", "high ARGUMENT-MISSING 1"),
        ("Banner", "high ARGUMENT-MISSING 1"),
        ("ForceCommand", "high ARGUMENT-MISSING 1"),
        ("Port \"22", "high QUOTE-OPEN 1"),
        ("Banner 'x", "high QUOTE-OPEN 1"),
        ("Port 22 23", "high ARGUMENT-EXTRA 1"),
        ("Port 0", "high VALUE-INVALID 1"),
        ("StrictModes maybe", "high VALUE-INVALID 1"),
        ("AuthorizedKeysCommand keys %u", "high VALUE-INVALID 1"),
        ("Port ssh", "low VALUE-UNCLEAR 1"),
        ("ListenAddress device.example", "low VALUE-UNCLEAR 1"),
        ("LoginGraceTime 0.5", "low VALUE-UNCLEAR 1"),
        ("KeyRegenerationInterval 3600", "info KEYWORD-IGNORED 1"),
    ] {
        assert_eq!(before(line), expected, "{line:?}");
    }
}

#[test]
fn ignored_keywords_are_counted() {
    let findings = audit_file("ServerKeyBits 1024\nUseLogin no\n", version(10, 6));
    let ignored = findings.iter().find(|finding| finding.kind == FindingKind::KeywordIgnored);
    assert_eq!(ignored.map(|finding| (finding.line, finding.count)), Some((Some(1), 2)));
}

#[test]
fn an_unreadable_value_is_not_missing() {
    // Otherwise the password default would be reported as well.
    assert_eq!(before("PasswordAuthentication maybe"), "high VALUE-INVALID 1");
}

#[test]
fn versions() {
    assert_eq!(
        found(&audit_file(QUIET, None)),
        "low KBDINT-OLD-NAME 3, info FORWARDING 0, info DEFAULTS-ASSUMED 0, \
         low ALGORITHM-DEFAULTS 0"
    );
    assert_eq!(
        found(&audit_file(QUIET, version(11, 0))),
        "info DEFAULTS-ASSUMED 0, low ALGORITHM-DEFAULTS 0, low VERSION-UNCHECKED 0"
    );
    for (minor, is_reported) in [(1, true), (2, false)] {
        let findings = audit_file("Include /etc/ssh/more\n", version(8, minor));
        assert_eq!(findings.contains(FindingKind::KeywordTooNew), is_reported);
        assert!(findings.contains(FindingKind::Include));
    }
}

#[test]
fn an_empty_file() {
    assert_eq!(
        found(&audit_file("", None)),
        "medium VALUE-UNKNOWN 0, medium VALUE-UNKNOWN 0, medium VALUE-UNKNOWN 0, \
         info FORWARDING 0, info NO-LOGIN-LIST 0, info LISTENS-EVERYWHERE 0, \
         info DEFAULTS-ASSUMED 0, low ALGORITHM-DEFAULTS 0"
    );
    let findings = audit_file("", version(9, 9));
    assert_eq!(
        found(&findings),
        "medium PASSWORD 0, info FORWARDING 0, info NO-LOGIN-LIST 0, \
         info LISTENS-EVERYWHERE 0, info DEFAULTS-ASSUMED 0"
    );
    assert_eq!(findings.highest_severity(), Some(Severity::Medium));
}

#[test]
fn output_of_sshd() {
    assert_eq!(found(&audit_dump(QUIET)), "low NOT-PRINTED 0, info ONE-CONNECTION 0");

    // Nothing is assumed.
    let findings = audit_dump("");
    assert_eq!(
        found(&findings),
        "medium VALUE-UNKNOWN 0, medium VALUE-UNKNOWN 0, medium VALUE-UNKNOWN 0, \
         info NO-LOGIN-LIST 0, low NOT-PRINTED 0, info ONE-CONNECTION 0"
    );
    for keyword in [
        Keyword::PasswordAuthentication,
        Keyword::KbdInteractiveAuthentication,
        Keyword::PermitRootLogin,
    ] {
        assert!(findings.contains(FindingKind::ValueUnknown(keyword)));
    }

    // Values without quotation marks, empty values, and a keyword of a
    // distribution.
    let text = format!("{QUIET}banner it's\nversionaddendum\ndebianbanner yes\n");
    assert_eq!(
        found(&audit_dump(&text)),
        "low KEYWORD-UNKNOWN 10, low NOT-PRINTED 0, info ONE-CONNECTION 0"
    );
}

#[test]
fn a_file_given_as_output() {
    let text = format!("{QUIET}Match all\nMatch all\n");
    assert_eq!(
        found(&audit_dump(&text)),
        "high WRONG-INPUT 8, low NOT-PRINTED 0, info ONE-CONNECTION 0"
    );
    let findings = audit_dump("Include /etc/ssh/more\n");
    assert!(findings.contains(FindingKind::WrongInput));
}

#[test]
fn repeated_keywords() {
    for (lines, expected) in [
        ("PermitRootLogin no\nPermitRootLogin yes", "low VALUE-IGNORED 2"),
        ("PermitRootLogin no\nPermitRootLogin NO", ""),
        (
            "PermitRootLogin yes\nPermitRootLogin no",
            "medium VALUE-IGNORED 2, medium ROOT-LOGIN 1",
        ),
        // Texts are not compared.
        ("Ciphers aes256-ctr\nCiphers aes256-ctr", "medium VALUE-IGNORED 2"),
        ("Port 22\nPort 2222", ""),
        ("AllowGroups a\nAllowGroups b", ""),
    ] {
        assert_eq!(before(lines), expected, "{lines}");
    }
}

#[test]
fn includes() {
    assert_eq!(before("Include /etc/ssh/more"), "medium INCLUDE 1");
    let text = format!("Include /etc/ssh/more\n{QUIET}");
    let findings = audit_file(&text, version(10, 6));
    assert_eq!(findings.iter().next().and_then(|finding| finding.related), Some(2));

    assert_eq!(after("Include /etc/ssh/more"), "low INCLUDE 8");
    assert_eq!(after("Match User guest\nInclude /etc/ssh/more"), "medium INCLUDE 9*");
    assert_eq!(after("Include"), "high ARGUMENT-MISSING 8, low INCLUDE 8");
}
