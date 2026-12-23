//! Files, characters, and how `exports` is written.

mod common;

use common::{in_exports, in_text, known, QUIET_EXPORTS};
use embedded_sec_nfs_exports_audit::{audit_files, FindingKind, Findings, Setup, SourceFile};

fn check(cases: &[(&str, &str)]) {
    for (text, expected) in cases {
        assert_eq!(in_text(text), *expected, "{text:?}");
    }
}

#[test]
fn whole_files() {
    let bytes = |text: &[u8]| in_exports(&[text], &known());
    assert_eq!(bytes(b""), "info NO-SHARES -");
    assert_eq!(bytes(b"# nothing\n\n"), "info NO-SHARES -");
    assert_eq!(bytes(b"\xFF\xFE/\0"), "high ENCODING 0:0, info NO-SHARES -");
    assert_eq!(
        bytes(b"\xEF\xBB\xBF/srv 10.0.0.5(ro,sec=krb5p)"),
        "medium BYTE-ORDER-MARK 0:1"
    );
    assert_eq!(
        bytes(b"/srv 10.0.0.5(ro,sec=krb5p)\r\n"),
        "medium CARRIAGE-RETURN 0:1"
    );
    assert_eq!(
        bytes(b"/srv/\xFC 10.0.0.5(ro,sec=krb5p)"),
        "low NOT-UTF8 0:1, low SUBTREE 0:1"
    );
    assert_eq!(
        bytes("/srv\u{a0} 10.0.0.5(ro,sec=krb5p)".as_bytes()),
        "medium MISLEADING-CHAR 0:1, low SUBTREE 0:1"
    );
    let long = format!("#{}\n", "a".repeat(5000));
    assert_eq!(
        bytes(long.as_bytes()),
        "medium LINE-TOO-LONG 0:1, info NO-SHARES -"
    );
    let long = "\n".repeat((1 << 20) + 1);
    assert_eq!(
        bytes(long.as_bytes()),
        "high FILE-TOO-LONG 0:0, info NO-SHARES -"
    );
}

#[test]
fn number_of_files() {
    let none: Findings<4> = audit_files(&[], &Setup::new());
    assert_eq!(common::found(&none), "high NO-FILES -");

    let empty = SourceFile::exports("", b"");
    let many: Findings<4> = audit_files(&[empty; 64], &known());
    assert!(!many.contains(FindingKind::TooManyFiles));
    let too_many: Findings<4> = audit_files(&[empty; 66], &known());
    assert_eq!(
        common::found(&too_many),
        "high TOO-MANY-FILES 64:0, info NO-CONF -, info NO-SHARES -"
    );
}

#[test]
fn names_of_files() {
    let audit = |name: &str| {
        let files = [SourceFile::exports(name, QUIET_EXPORTS.as_bytes())];
        let findings: Findings<4> = audit_files(&files, &known());
        common::found(&findings)
    };
    assert_eq!(audit("/etc/exports.d/data.exports"), "info NO-CONF -");
    assert_eq!(
        audit("/etc/exports.d/data"),
        "low NAME-NOT-READ 0:0, info NO-CONF -"
    );
}

#[test]
fn continued_lines() {
    check(&[
        (
            "/srv 10.0.0.5(ro,sec=krb5p) \\\n 10.0.0.6(ro,sec=krb5p,async)",
            "low ASYNC 0:2",
        ),
        ("/srv \\\n10.0.0.5(ro,sec=krb5p)", ""),
        ("/srv\\\n10.0.0.5(ro,sec=krb5p)", "medium CONTINUATION 0:2"),
        ("/srv 10.0.0.5(ro,sec=krb5p) \\", "low CONTINUATION-END 0:1"),
        (
            "# old \\\n/srv 10.0.0.5(ro,sec=krb5p)",
            "medium COMMENT-CONTINUED 0:1",
        ),
    ]);
}

#[test]
fn quotes_and_comments() {
    check(&[
        ("\"/srv\" 10.0.0.5(ro,sec=krb5p) # x", ""),
        (
            "\"/srv 10.0.0.5(ro,sec=krb5p)",
            "high QUOTE-OPEN 0:1, info NO-SHARES -",
        ),
        (
            "/srv \"10.0.0.5\"(ro,sec=krb5p)",
            "medium QUOTE 0:1, medium CLIENT-UNCLEAR 0:1",
        ),
        ("/srv 10.0.0.5(ro,sec=krb5p)#x", "medium HASH 0:1"),
    ]);
}

#[test]
fn brackets() {
    check(&[
        ("/srv 10.0.0.5(ro,sec=krb5p", "medium BRACKETS 0:1"),
        (
            "/srv 10.0.0.5(ro,sec=krb5p)10.0.0.6(ro,sec=krb5p)",
            "medium BRACKETS 0:1",
        ),
        ("/srv 10.0.0.5(ro, sec=krb5p)", "medium BLANK-IN-BRACKETS 0:1"),
        // What the options open still counts.
        (
            "/srv *(sync, rw)",
            "medium BLANK-IN-BRACKETS 0:1, high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1",
        ),
    ]);
}

#[test]
fn lists_of_options() {
    check(&[
        ("/srv 10.0.0.5(ro,sec=krb5p,maproot=x)", "medium OPTION-UNKNOWN 0:1"),
        ("/srv 10.0.0.5(ro,sec=krb5p,)", "low OPTION-EMPTY 0:1"),
        ("/srv 10.0.0.5()", "low OPTION-EMPTY 0:1, low SEC-SYS 0:1"),
        (
            "/srv 10.0.0.5(ro,rw,sec=krb5p)",
            "medium OPTION-CONTRADICTION(rw) 0:1",
        ),
        ("/srv 10.0.0.5(ro=x,sec=krb5p)", "medium OPTION-VALUE(ro) 0:1"),
        ("/srv 10.0.0.5(ro,sec=krb5p,mp=)", "medium OPTION-VALUE(mp) 0:1"),
    ]);
}
