//! The form of a text, broken rules and limits.

mod common;

use common::{check, check_each, short};
use embedded_sec_udev_rules_audit::{audit, Findings, Severity, MAX_FILE_LEN};

fn check_bytes(text: &[u8]) -> String {
    let findings: Findings<16> = audit(text);
    short(&findings)
}

#[test]
fn nothing_to_judge() {
    for text in ["", "\n", "# x\n", " \t\n"] {
        assert_eq!(check(text), "info NO-RULES 0");
    }
}

#[test]
fn other_encodings() {
    for text in [&b"\xFF\xFEM\0"[..], b"\xFE\xFF\0M", b"M\0O\0D\0", b"\0M\0O\0D"] {
        assert_eq!(check_bytes(text), "high UTF16 0");
    }
    assert_eq!(
        check("\u{FEFF}MODE=\"0600\"\n"),
        "medium MISLEADING-CHAR 1, medium RULE-BROKEN 1"
    );
    assert_eq!(
        check_bytes(b"MODE=\"0600\"\n# \xFF\n"),
        "medium MISLEADING-CHAR 2"
    );
}

#[test]
fn a_comment_hides_nothing() {
    assert_eq!(
        check("# x\0KERNEL==\"mem\", MODE=\"0666\"\n"),
        "high NUL 1, high WRITABLE-BY-ALL(Memory) 1"
    );
    assert_eq!(
        check("# x\rKERNEL==\"mem\", MODE=\"0666\"\n"),
        "medium CR 1, high WRITABLE-BY-ALL(Memory) 1"
    );
    assert_eq!(check("MODE=\"0600\"\r\nMODE=\"0600\"\r\n"), "medium CR 1");
}

#[test]
fn continued_rules() {
    assert_eq!(
        check("\nKERNEL==\"mem\", \\\n  MODE=\"0666\"\n"),
        "high WRITABLE-BY-ALL(Memory) 2"
    );
    assert_eq!(
        check("KERNEL==\"mem\", \\\n# x\nMODE=\"0666\"\n"),
        "low COMMENT-IN-RULE 1, high WRITABLE-BY-ALL(Memory) 1"
    );
    assert_eq!(check("MODE=\"0600\"\\"), "medium CONTINUED-AT-END 1");
    // The second line is a rule of its own.
    assert_eq!(
        check("KERNEL==\"mem\"\\ \nMODE=\"0666\"\n"),
        "medium RULE-BROKEN 1, high WRITABLE-BY-ALL(AllDevices) 2"
    );
}

#[test]
fn rules_that_udev_ignores() {
    check_each(&[
        ("x", "medium RULE-BROKEN"),
        // A line of mdev.conf.
        ("sd[a-z] root:disk 660", "medium RULE-BROKEN"),
        (
            r#"KERNEL=="mem", MODE="0666", x"#,
            "medium RULE-BROKEN, high WRITABLE-BY-ALL(Memory)",
        ),
        (
            r#"KERNEL=="mem", MODE="0666"#,
            "medium RULE-BROKEN",
        ),
        (r#"MODES="0666""#, "medium KEY-UNKNOWN"),
        (r#"ENV="x""#, "medium ATTRIBUTE-WRONG"),
        (r#"KERNEL="mem""#, "medium OPERATOR-WRONG"),
        (
            r#"KERNEL="mem", MODE="0666""#,
            "medium OPERATOR-WRONG, high WRITABLE-BY-ALL(Memory)",
        ),
    ]);
}

#[test]
fn rules_that_work() {
    check_each(&[
        (
            r#"KERNEL=="mem" MODE="0666""#,
            "high WRITABLE-BY-ALL(Memory)",
        ),
        (
            r#"MODE = "0666" , KERNEL == "mem""#,
            "high WRITABLE-BY-ALL(Memory)",
        ),
        (
            r#"KERNEL=="mem", MODE=e"\x30666""#,
            "info NEEDS-RELEASE, high WRITABLE-BY-ALL(Memory)",
        ),
        (
            r#"ENV{A}=e"\q""#,
            "medium VALUE-UNCLEAR, info NEEDS-RELEASE",
        ),
    ]);
}

#[test]
fn limits() {
    let long = format!("ENV{{A}}=\"{}\"\nMODE=\"0666\"\n", "x".repeat(4096));
    assert_eq!(
        check(&long),
        "high RULE-TOO-LONG 1, high WRITABLE-BY-ALL(AllDevices) 2"
    );
    let many = "ENV{A}=\"b\", ".repeat(65);
    assert_eq!(check(&many), "high TOO-MANY-EXPRESSIONS 1");

    let mut text = vec![b'#'; MAX_FILE_LEN];
    assert_eq!(check_bytes(&text), "info NO-RULES 0");
    text.push(b'#');
    assert_eq!(check_bytes(&text), "high FILE-TOO-LARGE 0");
}

#[test]
fn a_full_list() {
    let text = b"MODE=\"0600\", x\nMODE=\"0666\"\n";
    let findings: Findings<1> = audit(text);
    assert_eq!(short(&findings), "medium RULE-BROKEN 1");
    assert_eq!(findings.dropped(), 1);
    assert_eq!(findings.highest_severity(), Some(Severity::High));
    let findings: Findings<0> = audit(text);
    assert_eq!((findings.len(), findings.dropped()), (0, 2));
}
