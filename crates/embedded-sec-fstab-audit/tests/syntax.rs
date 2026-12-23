//! Lines, fields, escapes, encodings.

mod common;

use common::{after, audit_text, found, table, unknown, QUIET};
use embedded_sec_fstab_audit::{audit, Context, FindingKind, Findings, Reader, Severity};

#[test]
fn a_protected_table_has_no_findings() {
    assert_eq!(table(Reader::Unknown, QUIET), "");
    assert_eq!(unknown("# a comment\n\n  # another one"), "");
    assert_eq!(unknown("/dev/a\t/data  ext4\tnosuid,nodev,noexec 0 2"), "");
}

#[test]
fn an_empty_text_mounts_nothing() {
    let expected = "info ROOT-NOT-IN-TEXT 0, info TMP-NOT-IN-TEXT 0";
    assert_eq!(table(Reader::Unknown, ""), expected);
    assert_eq!(table(Reader::Unknown, "# nothing\n"), expected);
}

#[test]
fn malformed_lines() {
    for line in ["/dev/a", "/dev/a /data", "/dev/a data ext4 ro", "/dev/a none ext4"] {
        assert_eq!(unknown(line), "medium LINE-MALFORMED 3", "{line}");
    }
}

#[test]
fn missing_and_extra_fields() {
    assert_eq!(
        unknown("/dev/a /data ext4"),
        "low OPTIONS-MISSING 3, medium SUID-ALLOWED 3, low DEV-ALLOWED 3, low EXEC-ALLOWED 3"
    );
    // A blank in the options: what follows it does not count.
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev, noexec"),
        "medium EXTRA-TEXT 3, low EXEC-ALLOWED 3"
    );
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec # note"),
        "medium EXTRA-TEXT 3"
    );
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec 0 0 0"),
        "medium EXTRA-TEXT 3"
    );
}

#[test]
fn escapes() {
    // `\141` is the letter a, so the mount point is a data directory.
    assert_eq!(
        unknown("/dev/a /d\\141ta ext4 nodev,noexec"),
        "medium UNUSUAL-ESCAPE 3, medium SUID-ALLOWED 3"
    );
    assert_eq!(unknown("/dev/a /data/a\\040b ext4 nosuid,nodev,noexec"), "");
}

#[test]
fn commas_in_quotation_marks() {
    let line = "/dev/a /data ext4 context=\"a,b\",nosuid,nodev,noexec";
    let both = "medium OPTIONS-UNCLEAR 3, medium OPTION-NOT-JUDGED 3";
    assert_eq!(unknown(line), both);
    assert_eq!(after(Reader::BusyBox, line), both);
    for reader in [
        Reader::UtilLinux,
        Reader::UtilLinuxBefore2_27,
        Reader::Systemd,
    ] {
        assert_eq!(after(reader, line), "medium OPTION-NOT-JUDGED 3");
    }
    let open = "/dev/a /data ext4 nosuid,nodev,noexec,context=\"a,b";
    assert_eq!(after(Reader::UtilLinux, open), both);
}

#[test]
fn options_and_values_that_are_not_known() {
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec,nosiud,example=1"),
        "low OPTION-UNKNOWN 3*2"
    );
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec,ro=example"),
        "medium VALUE-UNCLEAR 3"
    );
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec,x-systemd.verity"),
        "low OPTION-UNKNOWN 3"
    );
}

#[test]
fn a_nul_byte_ends_the_line() {
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec\0,suid"),
        "high NUL 3"
    );
}

#[test]
fn carriage_returns_are_counted() {
    assert_eq!(
        unknown(
            "# a comment\r\n\
             /dev/a /data ext4 nosuid,nodev,noexec\r\n\
             /dev/b /srv ext4 nosuid,nodev,noexec 0 0\r"
        ),
        "medium CARRIAGE-RETURN 4*2"
    );
}

#[test]
fn misleading_text() {
    assert_eq!(unknown("# a\u{202E}b"), "medium MISLEADING-CHAR 3");
    // A no-break space does not separate fields.
    assert_eq!(
        unknown("/dev/a\u{A0}/data ext4 ro"),
        "medium MISLEADING-CHAR 3, medium LINE-MALFORMED 3"
    );
}

#[test]
fn encodings() {
    assert_eq!(
        table(Reader::Unknown, &format!("\u{FEFF}{QUIET}")),
        "medium BYTE-ORDER-MARK 1"
    );
    for text in [&b"\xFF\xFE/\0"[..], b"\xFE\xFF\0/"] {
        assert_eq!(found(&audit_text(text, &Context::default())), "high UTF16 0");
    }
}

#[test]
fn long_lines() {
    assert_eq!(unknown(&"#".repeat(1024)), "");
    assert_eq!(unknown(&"#".repeat(1025)), "medium LONG-LINE 3");
}

#[test]
fn two_dots_in_a_path() {
    assert_eq!(
        unknown("/dev/a /data/../tmp ext4 nosuid,nodev,noexec"),
        "medium PATH-UNCLEAR 3"
    );
}

#[test]
fn comparisons_are_bounded() {
    let mut text = String::new();
    for number in 0..4000 {
        text += &format!("proc /a{number} proc hidepid=2\n");
    }
    let findings: Findings<8> = audit(text.as_bytes(), &Context::default());
    assert_eq!(findings.dropped(), 0);
    assert_eq!(findings.contains(FindingKind::WorkLimit), Some(true));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}

#[test]
fn long_paths_cost_more_work() {
    // Swap needs no comparison, so there is one walk, over 144 KB. A path of 4001
    // bytes makes it 63 times as expensive.
    let swap = "/dev/zram0 none swap sw\n".repeat(6000);
    for (length, is_limited) in [(10, false), (4000, true)] {
        let text = format!("{swap}proc /{} proc hidepid=2\n", "a".repeat(length));
        let findings: Findings<8> = audit(text.as_bytes(), &Context::default());
        assert_eq!(findings.contains(FindingKind::WorkLimit), Some(is_limited));
    }
}
