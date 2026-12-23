//! Files: which are read, their form, settings, times, and lists of accounts.

mod common;

use common::{check_file, list};
use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind, FindingKind, Severity};

const PROGRAMS: [CronProgram; 5] = [
    CronProgram::Debian,
    CronProgram::Cronie,
    CronProgram::BusyBox,
    CronProgram::Dcron,
    CronProgram::Unknown,
];

/// Judges a text of one kind with each program, in the order of `PROGRAMS`.
#[track_caller]
fn check_programs(kind: FileKind, text: &str, expected: [&[&str]; 5]) {
    for (program, expected) in PROGRAMS.into_iter().zip(expected) {
        check_file(kind, program, text, expected);
    }
}

#[test]
fn nothing_and_empty_texts() {
    assert_eq!(list(&[], CronProgram::Debian), ["high NO-FILE -"]);
    for text in ["", "\n", "# a\n\n", "# a"] {
        check_file(FileKind::User, CronProgram::BusyBox, text, &["info FILE-EMPTY 1"]);
    }
}

#[test]
fn encodings() {
    let user = |text: &[u8]| {
        let files = [File::new(FileKind::User, "root", text)];
        let findings = audit_crontabs::<8>(&files, CronProgram::Cronie);
        findings
            .iter()
            .map(|finding| (finding.severity, finding.kind))
            .collect::<Vec<_>>()
    };
    let not_judged = (Severity::Info, FindingKind::NotJudged);
    assert_eq!(user(b"\xFF\xFE1\0"), [(Severity::High, FindingKind::Utf16)]);
    assert_eq!(
        user(b"\xEF\xBB\xBF1 2 * * * a\n"),
        [(Severity::Medium, FindingKind::ByteOrderMark), not_judged]
    );
    assert_eq!(
        user(b"1 2 * * * a\0b\n"),
        [(Severity::High, FindingKind::NulByte), not_judged]
    );
    assert_eq!(
        user(b"1 2 * * * a\r\n"),
        [(Severity::Medium, FindingKind::CarriageReturn), not_judged]
    );
    assert_eq!(
        user("# \u{202E}\n1 2 * * * a\n".as_bytes()),
        [(Severity::Medium, FindingKind::MisleadingCharacter), not_judged]
    );
}

#[test]
fn kinds_that_are_not_read() {
    let not_read: &[&str] = &["medium FILE-NOT-READ 1"];
    let judged: &[&str] = &["info NOT-JUDGED 1", "info ROOT 1"];
    check_programs(
        FileKind::System,
        "1 2 * * * root a\n",
        [judged, judged, not_read, not_read, judged],
    );
    // dcron has no column for the account.
    let extra: &[&str] = &["medium USER-EXTRA 1", "info NOT-JUDGED 1"];
    check_programs(
        FileKind::Directory,
        "1 2 * * * root a\n",
        [judged, judged, not_read, extra, judged],
    );
}

#[test]
fn names_in_cron_d() {
    let judge = |name: &str, program| list(&[(FileKind::Directory, name, "# a\n")], program);
    let skipped = ["medium FILE-SKIPPED 0:1"];
    let empty = ["info FILE-EMPTY 0:1"];
    let backup = ["medium FILE-BACKUP 0:1", "info FILE-EMPTY 0:1"];
    assert_eq!(judge("/etc/cron.d/a", CronProgram::Debian), empty);
    assert_eq!(judge("a.b", CronProgram::Debian), skipped);
    assert_eq!(judge("a.dpkg-old", CronProgram::Debian), skipped);
    assert_eq!(judge("a.b", CronProgram::Cronie), empty);
    assert_eq!(judge("a~", CronProgram::Cronie), skipped);
    assert_eq!(judge("a.dpkg-old", CronProgram::Cronie), backup);
    assert_eq!(judge("a.bak", CronProgram::Unknown), backup);
    assert_eq!(
        judge("a.b", CronProgram::Unknown),
        ["low FILE-SKIPPED 0:1", "info FILE-EMPTY 0:1"]
    );
}

#[test]
fn unreadable_lines() {
    let whole: &[&str] = &["high LINE-SYNTAX 2 minute", "info NOT-JUDGED 1"];
    let line: &[&str] = &["medium LINE-SYNTAX 2 minute", "info NOT-JUDGED 1"];
    check_programs(
        FileKind::User,
        "1 2 * * * a\n61 2 * * * a\n",
        [whole, line, line, line, whole],
    );
    // A dangerous command is still found.
    check_file(
        FileKind::User,
        CronProgram::Cronie,
        "61 2 * * * /tmp/a\n1 2 * *\n",
        &[
            "medium LINE-SYNTAX 1 minute",
            "high PROGRAM-WRITABLE 1",
            "medium LINE-SYNTAX 2",
            "info NOT-JUDGED 1",
        ],
    );
    let whole: &[&str] = &["high NEWLINE 1", "info NOT-JUDGED 1"];
    let line: &[&str] = &["medium NEWLINE 1", "info NOT-JUDGED 1"];
    check_programs(
        FileKind::User,
        "1 2 * * * a",
        [whole, line, &["info NOT-JUDGED 1"], line, whole],
    );
}

#[test]
fn accounts_in_lines() {
    check_file(
        FileKind::System,
        CronProgram::Debian,
        "1 2 * * * /tmp/a\n1 2 * * * bob /tmp/a\n",
        &[
            "high USER-MISSING 1",
            "high PROGRAM-WRITABLE 1",
            "medium PROGRAM-WRITABLE 2",
            "info NOT-JUDGED 1",
            "info ROOT 1",
        ],
    );
    check_file(
        FileKind::User,
        CronProgram::BusyBox,
        "1 2 * * * root /tmp/a\n",
        &["medium USER-EXTRA 1", "high PROGRAM-WRITABLE 1", "info NOT-JUDGED 1"],
    );
}

#[test]
fn times() {
    check_file(
        FileKind::User,
        CronProgram::Debian,
        "1 2 30 2 * a\n1 2 13 * 5 a\n*/90 2 * * * a\n* * * * * a\n* * * * * a\n@reboot /tmp/a\n",
        &[
            "medium TIME-NEVER 1",
            "low TIME-DAYS 2",
            "low TIME-STEP 3 minute",
            "high PROGRAM-WRITABLE 6",
            "low REBOOT-PLACE 6",
            "info NOT-JUDGED 1",
            "info EVERY-MINUTE 4",
        ],
    );
}

#[test]
fn percent_and_lines_that_are_joined() {
    let cut: &[&str] = &["medium PERCENT 1", "info NOT-JUDGED 1"];
    let whole: &[&str] = &["high PROGRAM-WRITABLE 1", "info NOT-JUDGED 1"];
    let both: &[&str] = &["medium PERCENT 1", "high PROGRAM-WRITABLE 1", "info NOT-JUDGED 1"];
    check_programs(
        FileKind::User,
        "1 2 * * * a %; /tmp/a\n",
        [cut, cut, whole, whole, both],
    );

    let joined = "1 2 * * * a; \\\n/tmp/a\n";
    let found: &[&str] = &["high PROGRAM-WRITABLE 1", "info NOT-JUDGED 1"];
    check_file(FileKind::User, CronProgram::BusyBox, joined, found);
    let single: &[&str] = &["medium LINE-SYNTAX 2", "info NOT-JUDGED 1"];
    check_file(FileKind::User, CronProgram::Cronie, joined, single);
}

#[test]
fn settings() {
    check_file(
        FileKind::User,
        CronProgram::Debian,
        "PATH=/tmp:$HOME/bin:.:/bin\n\
         SHELL=/tmp/sh\n\
         SHELL=/bin/false\n\
         HOME=/tmp\n\
         PYTHONPATH=/home/bob/a\n\
         LANG=$A\n\
         MAIL_TO=a\n\
         CRON_TZ=UTC\n\
         MAILTO=\"a b\"\n\
         MAILTO=a@b.example\n\
         MAILTO=\"\"\n\
         MAILTO=root@localhost\n\
         API_TOKEN=abcd\n\
         1 2 * * * ./a\n\
         1 2 * * * b\n",
        &[
            "high PATH-OPEN 1",
            "medium PATH-RELATIVE 1",
            "medium PATH-VARIABLE 1",
            "high PROGRAM-WRITABLE 2 SHELL",
            "medium SHELL 3",
            "high ENV-WRITABLE 4 HOME",
            "high ENV-WRITABLE 5 PYTHONPATH",
            "low ENV-VARIABLE 6",
            "low ENV-NAME 7",
            "low ENV-NO-EFFECT 8",
            "low MAIL-VALUE 9",
            "low MAIL-OUTSIDE 10",
            "info MAIL-OFF 11",
            "medium SECRET 13",
            // The command starts in the home directory.
            "high PROGRAM-WRITABLE 14",
            "high PROGRAM-WRITABLE 15",
            "info NOT-JUDGED 14",
        ],
    );
}

#[test]
fn settings_of_other_programs() {
    let none: &[&str] = &["low ENV-NO-EFFECT 1", "info NOT-JUDGED 2"];
    let judged: &[&str] = &["info NOT-JUDGED 2"];
    let text = "CRON_TZ=UTC\n1 2 * * * a\n";
    check_programs(FileKind::User, text, [none, judged, none, none, none]);
    // BusyBox knows PATH, but not with blanks.
    let open: &[&str] = &["high PATH-OPEN 1", "info NOT-JUDGED 2"];
    let text = "PATH=/tmp\n1 2 * * * a\n";
    check_programs(FileKind::User, text, [open, open, open, none, open]);
    let text = "PATH = /tmp\n1 2 * * * a\n";
    check_programs(FileKind::User, text, [open, open, none, none, open]);
}

#[test]
fn anacrontab() {
    check_file(
        FileKind::Anacrontab,
        CronProgram::Cronie,
        "RANDOM_DELAY=45\n1 5 a.daily /tmp/a\nx 5 a.daily a\n7 5 b a \\\n%b",
        &[
            "high PROGRAM-WRITABLE 2",
            "medium LINE-SYNTAX 3",
            "low NEWLINE 4",
            "info NOT-JUDGED 2",
        ],
    );
}

#[test]
fn long_lines_and_many_lines() {
    // The line has 1024 bytes, and then one more.
    let start = "1 2 * * * a ";
    let text = String::from(start) + &"b".repeat(1024 - start.len());
    let line = text.clone() + "\n";
    check_file(FileKind::User, CronProgram::Cronie, &line, &["info NOT-JUDGED 1"]);
    let line = text + "b\n1 2 * * * a\n";
    let expected = &["high LINE-LONG 1", "info NOT-JUDGED 2"];
    check_file(FileKind::User, CronProgram::Cronie, &line, expected);

    let lines = "\n".repeat(20_000);
    let expected = &["info FILE-EMPTY 1"];
    check_file(FileKind::User, CronProgram::Cronie, &lines, expected);
    let lines = lines + "\n";
    let expected = &["high LIMIT 20001", "info FILE-EMPTY 1"];
    check_file(FileKind::User, CronProgram::Cronie, &lines, expected);
}

#[test]
fn lists_of_accounts() {
    let judge = |allow: Option<&str>, deny: Option<&str>| {
        let mut files = Vec::new();
        files.extend(allow.map(|text| (FileKind::Allow, "cron.allow", text)));
        files.extend(deny.map(|text| (FileKind::Deny, "cron.deny", text)));
        list(&files, CronProgram::Debian)
    };
    let none: [&str; 0] = [];
    assert_eq!(judge(Some("root\n"), None), none);
    assert_eq!(judge(Some("root\n"), Some("\n")), none);
    assert_eq!(judge(None, Some("bob\n")), ["info ACCESS-OPEN 0:1"]);
    assert_eq!(judge(Some("root\n"), Some("bob\n")), ["low ACCESS-IGNORED 1:1"]);
    assert_eq!(
        judge(Some("# a\nroot\n bob\n"), Some("eve\nbob\n")),
        ["low ACCESS-IGNORED 1:1", "medium ACCESS-CONFLICT 1:2"]
    );
    assert_eq!(judge(Some("root bob\n"), None), ["low ACCESS-LINE 0:1"]);
    assert_eq!(
        judge(None, Some("\nALL\n")),
        ["medium ACCESS-LINE 0:2", "info ACCESS-OPEN 0:1"]
    );
    let many = "a\n".repeat(257);
    assert_eq!(judge(Some(&many), None), ["low LIMIT 0:257"]);
    let twice = [
        (FileKind::Allow, "cron.allow", "root\n"),
        (FileKind::Allow, "cron.allow", "root\n"),
    ];
    assert_eq!(list(&twice, CronProgram::Debian), ["medium LIMIT 1:1"]);
}

#[test]
fn dropped_findings() {
    let text = b"1 2 * * * /tmp/a\n1 2 * * * $X\n";
    let files = [File::new(FileKind::User, "root", text)];
    let findings = audit_crontabs::<1>(&files, CronProgram::Debian);
    // Program in line 1, unclear command in line 2, note about unknown programs.
    assert_eq!((findings.len(), findings.dropped()), (1, 2));
    assert_eq!(findings.contains(FindingKind::ProgramWritable), Some(true));
    assert_eq!(findings.contains(FindingKind::Unclear), None);
    let findings = audit_crontabs::<0>(&files, CronProgram::Debian);
    assert_eq!(findings.highest_severity(), Some(Severity::High));
    assert!(!findings.is_empty());
}
