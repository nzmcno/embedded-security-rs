//! How lines are read, and what is not read.

mod common;

use common::{after, config, found, QUIET};
use embedded_sec_snmpd_config_audit::{audit, FindingKind, Findings, Input, Severity};

const READ: &str = "low COMMUNITY-READ 3";

#[test]
fn spellings_of_one_line() {
    for line in [
        "rocommunity example 127.0.0.1 .1.3.6.1.2",
        "\tROCommunity   example\t127.0.0.1 .1.3.6.1.2 \r",
        "\"rocommunity\" \"example\" '127.0.0.1' .1.3.6.1.2 # comment",
        "[snmpd] rocommunity example 127.0.0.1 .1.3.6.1.2",
        "[snmp]\n[snmpd]\nrocommunity example 127.0.0.1 .1.3.6.1.2",
    ] {
        let line_number = 2 + line.lines().count();
        assert_eq!(after(line), format!("low COMMUNITY-READ {line_number}"), "{line}");
    }
    assert_eq!(after("# rwcommunity example"), "");
}

#[test]
fn lines_that_the_agent_skips() {
    let cases = [
        ("rocommunity", "LINE-REFUSED"),
        ("rocommunity # example", "LINE-REFUSED"),
        ("[other] rocommunity example", "LINE-REFUSED"),
        ("include /etc/example", "LINE-REFUSED"),
        ("IncludeDir /etc/example", "KEYWORD-UNKNOWN"),
        ("rocommunity=example", "KEYWORD-UNKNOWN"),
        ("rocomunity example", "KEYWORD-UNKNOWN"),
        ("[snmp] rocommunity example", "WRONG-SECTION"),
        ("defVersion 3", "WRONG-SECTION"),
    ];
    for (line, code) in cases {
        assert_eq!(after(line), format!("medium {code} 3"), "{line}");
    }
}

#[test]
fn includes() {
    for line in ["includeDir /etc/example", "includefile example", "includeSEARCH example"] {
        assert_eq!(after(line), "high INCLUDE 3", "{line}");
    }
}

#[test]
fn doubtful_characters() {
    let line = "rocommunity example 127.0.0.1 .1.3.6.1.2";
    assert_eq!(after(&format!("{line}\0 rest")), format!("high NUL 3, {READ}"));
    assert_eq!(
        after(&format!("{line} # \u{202E}")),
        format!("medium MISLEADING-CHAR 3, {READ}")
    );
    assert_eq!(
        after("createUser \"alice"),
        "medium QUOTE-OPEN 3, low CREATED-NO-AUTH 3"
    );
}

#[test]
fn long_lines() {
    let blanks = " ".repeat(1024);
    assert_eq!(
        after(&format!("rocommunity{blanks}example 127.0.0.1 .1.3.6.1.2")),
        format!("medium NOT-JUDGED 3, {READ}")
    );
    assert_eq!(after(&format!("sysContact{blanks}example")), "");
}

#[test]
fn encodings() {
    assert_eq!(
        config(&format!("\u{FEFF}{QUIET}")),
        "medium BYTE-ORDER-MARK 1, medium KEYWORD-UNKNOWN 1, info USER-READ 2, \
         low LISTENS-DEFAULT 0"
    );
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend("rwcommunity example\n".encode_utf16().flat_map(u16::to_le_bytes));
    let findings: Findings<8> = audit(&utf16, Input::Config);
    assert_eq!(found(&findings), "high UTF16 0");
}

#[test]
fn an_empty_text() {
    assert_eq!(config(""), "low LISTENS-DEFAULT 0, info NO-ACCESS 0");
}

#[test]
fn too_much_work() {
    // 8 MB are allowed. Each line needs a walk over 2 MB to look for an earlier one, and
    // the first line another one for the view `none`.
    let comment = format!("#{}\n", "x".repeat(2_000_000));
    let line = |name: &str| format!("rocommunity {name} 127.0.0.1 .1.3.6.1.2\n");
    let two = format!("{comment}{}{}", line("a"), line("b"));
    let three = format!("{two}{}", line("c"));

    let findings: Findings<8> = audit(two.as_bytes(), Input::Config);
    assert_eq!(findings.contains(FindingKind::WorkLimit), Some(false));
    let findings: Findings<8> = audit(three.as_bytes(), Input::Config);
    assert_eq!(findings.contains(FindingKind::WorkLimit), Some(true));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}
