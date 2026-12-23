//! Texts, includes, syntax and aliases.

mod common;

use common::{check, check_with, list, version, BASE, POLICY};
use embedded_sec_sudoers_audit::{audit_sudoers, File, FindingKind, Policy};

/// Audits a text without `BASE`.
#[track_caller]
fn alone(text: &str, expected: &[&str]) {
    assert_eq!(list(&[("/etc/sudoers", text)], &POLICY), expected, "{text:?}");
}

#[test]
fn nothing_to_judge() {
    assert_eq!(list(&[], &POLICY), ["high SDO-NO-FILE -"]);
    alone("", &["low SDO-FILE-EMPTY -"]);
    alone("# only a comment\n\n", &["low SDO-FILE-EMPTY -"]);
    alone("b\0o\0b\0", &["high SDO-UTF16 0:1", "low SDO-FILE-EMPTY -"]);
}

#[test]
fn characters() {
    alone(
        "\u{FEFF}# x\nDefaults secure_path=/bin\n",
        &["medium SDO-BYTE-ORDER-MARK 0:1", "high SDO-SYNTAX 0:1"],
    );
    // sudo does not see the second command.
    check("bob ALL=/sbin/reboot\0, ALL", &["medium SDO-NUL-BYTE 0:2"]);
    check(
        "bob ALL=/sbin/reboot # \u{202E}x",
        &["medium SDO-MISLEADING-CHAR 0:2"],
    );
    check("bob ALL=/sbin/reboot\r\n", &[]);
}

#[test]
fn syntax() {
    for text in [
        "bob ALL",
        "bob ALL=",
        "bob ALL=(ALL ALL",
        "bob ALL=NOPASSWD ALL",
        "bob ALL=ALL ALL",
        "bob ALL=NOPASSWD: CWD=/a /sbin/reboot",
        "bob ALL=\"/sbin/reboot\"",
        "User_Alias admins=bob",
        "User_Alias A=",
        "Host_Alias CWD=a",
        "Cmnd_Alias ALL=/sbin/reboot",
        "Defaults",
        "@include",
    ] {
        let expected: &[&str] = match text {
            // What stands in front of the error is judged.
            "bob ALL=ALL ALL" => &["medium SDO-ALL-PASSWORD 0:2", "high SDO-SYNTAX 0:2"],
            // Without the colon it could be the name of an alias.
            "bob ALL=NOPASSWD ALL" => &["high SDO-SYNTAX 0:2", "medium SDO-ALIAS-UNDEFINED 0:2"],
            "User_Alias A=" => &["high SDO-SYNTAX 0:2", "low SDO-ALIAS-UNUSED 0:2"],
            _ => &["high SDO-SYNTAX 0:2"],
        };
        check(text, expected);
    }
    // The next line is judged all the same.
    check(
        "bob\nbob ALL=ALL",
        &["medium SDO-ALL-PASSWORD 0:3", "high SDO-SYNTAX 0:2"],
    );
}

#[test]
fn comments_that_look_like_includes() {
    check(" #include /etc/x", &["medium SDO-INCLUDE-COMMENT 0:2"]);
    check("#includedir/etc/x", &["medium SDO-INCLUDE-COMMENT 0:2"]);
    check("#included by hand", &[]);
}

#[test]
fn includes_that_are_missing() {
    let all = POLICY.with_all_files();
    for text in ["@include /etc/x", "#include /etc/x"] {
        check(text, &["high SDO-INCLUDE 0:2"]);
        check_with(&all, text, &["info SDO-INCLUDE 0:2"]);
    }
    check("@includedir /etc/sudoers.d", &["high SDO-INCLUDE 0:2"]);
    check_with(&all, "@includedir /etc/sudoers.d", &[]);
    // sudo puts the name of the host in for `%h`.
    for text in ["@include /etc/sudoers.%h", "@includedir /etc/%h"] {
        check_with(&all, text, &["high SDO-INCLUDE 0:2"]);
    }
    with_files(
        "@include /etc/sudoers.%h",
        &[("/etc/sudoers.%h", "bob ALL=ALL")],
        &all,
        &["medium SDO-ALL-PASSWORD 1:1"],
    );
    check(
        "@include /tmp/x",
        &["high SDO-FILE-WRITABLE 0:2", "high SDO-INCLUDE 0:2"],
    );
    let old = version(9, 0, 0);
    let (vulnerable, missing) = ("high SDO-VERSION-VULNERABLE -", "high SDO-INCLUDE 0:2");
    let pty = "low SDO-PTY-OFF -";
    check_with(
        &old,
        "@include /etc/x",
        &[vulnerable, missing, pty, "medium SDO-NOT-SUPPORTED 0:2"],
    );
    check_with(&old, "#include /etc/x", &[vulnerable, missing, pty]);
}

/// Audits a main text behind `BASE`, with other files.
#[track_caller]
fn with_files(main: &str, others: &[(&str, &str)], policy: &Policy<'_>, expected: &[&str]) {
    let main = format!("{BASE}{main}");
    let mut files = vec![("/etc/sudoers", main.as_str())];
    files.extend_from_slice(others);
    assert_eq!(list(&files, policy), expected, "{main}");
}

#[test]
fn directories() {
    let others = [
        ("/etc/sudoers.d/web", "bob ALL=ALL"),
        ("/etc/sudoers.d/web.conf", "bob ALL=NOPASSWD: ALL"),
        ("/etc/sudoers.d/old~", "bob ALL=NOPASSWD: ALL"),
    ];
    let skipped = ["medium SDO-FILE-SKIPPED 2:1", "medium SDO-FILE-SKIPPED 3:1"];
    let rule = "medium SDO-ALL-PASSWORD 1:1";
    with_files(
        "@includedir /etc/sudoers.d",
        &others,
        &POLICY,
        &["low SDO-INCLUDE-DIR 0:2", skipped[0], skipped[1], rule],
    );
    with_files(
        "@includedir sudoers.d/",
        &others,
        &POLICY.with_all_files(),
        &[skipped[0], skipped[1], rule],
    );
}

#[test]
fn order_of_the_texts() {
    let off = [("/etc/a", "Defaults !authenticate")];
    with_files("@include /etc/a\nDefaults authenticate", &off, &POLICY, &[]);
    with_files(
        "Defaults authenticate\n@include a",
        &off,
        &POLICY,
        &["high SDO-AUTH-OFF 1:1 authenticate"],
    );
    with_files(
        "Defaults authenticate",
        &off,
        &POLICY,
        &[
            "medium SDO-FILE-NOT-INCLUDED 1:1",
            "high SDO-AUTH-OFF 1:1 authenticate",
        ],
    );
    // A file that is included twice, and one that includes the file above it.
    let rule = "medium SDO-ALL-PASSWORD 1:1";
    with_files(
        "@include /etc/a\n@include /etc/a",
        &[("/etc/a", "bob ALL=ALL")],
        &POLICY,
        &[rule, "high SDO-LIMIT 0:3"],
    );
    with_files(
        "@include /etc/a",
        &[("/etc/a", "bob ALL=ALL\n@include /etc/sudoers")],
        &POLICY,
        &[rule, "high SDO-SYNTAX 1:2"],
    );
}

#[test]
fn aliases() {
    let undefined = "medium SDO-ALIAS-UNDEFINED";
    check(
        "ADMINS ALL=ALL",
        &["medium SDO-ALL-PASSWORD 0:2", &format!("{undefined} 0:2")],
    );
    check("User_Alias A=bob", &["low SDO-ALIAS-UNUSED 0:2"]);
    // Used before it is defined.
    check("A ALL=ALL\nUser_Alias A=bob", &["medium SDO-ALL-PASSWORD 0:2"]);
    // The first definition counts.
    check(
        "User_Alias A=root : A=bob\nA ALL=ALL",
        &["medium SDO-ALIAS-TWICE 0:2"],
    );
    check(
        "Cmnd_Alias A=B, /usr/bin/vi : B=A\nbob ALL=A",
        &["medium SDO-COMMAND-FULL 0:3 vi", "medium SDO-ALIAS-LOOP 0:2"],
    );
    // An alias for users is none for commands.
    check(
        "User_Alias A=bob\nbob ALL=A",
        &[&format!("{undefined} 0:3"), "low SDO-ALIAS-UNUSED 0:2"],
    );
    // `!` in front of an alias turns `!` inside around.
    check(
        "Cmnd_Alias A=!/usr/bin/vi\nbob ALL=!A",
        &["medium SDO-COMMAND-FULL 0:3 vi"],
    );
}

#[test]
fn places_in_aliases() {
    let text = "Cmnd_Alias A=/sbin/reboot, \\\n /usr/bin/vi\nbob ALL=A\n";
    let findings = audit_sudoers::<8>(&[File::new("/etc/sudoers", text.as_bytes())], &POLICY);
    let finding = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::CommandFull)
        .unwrap();
    assert_eq!(finding.place.map(|place| place.line), Some(3));
    assert_eq!(finding.related.map(|place| place.line), Some(2));
}

#[test]
fn limits() {
    let aliases: String = (0..65).map(|n| format!("User_Alias A{n}=bob\n")).collect();
    check(&aliases, &["high SDO-LIMIT 0:66", "low SDO-ALIAS-UNUSED 0:2"]);

    let refusals: String = (0..33).map(|n| format!(", !/opt/a{n}")).collect();
    check(
        &format!("bob ALL=ALL{refusals}"),
        &[
            "medium SDO-ALL-PASSWORD 0:2",
            "medium SDO-REFUSAL 0:2",
            "high SDO-LIMIT 0:2",
        ],
    );

    let names: Vec<String> = (0..65).map(|n| format!("/etc/{n}")).collect();
    let files: Vec<File<'_>> = names.iter().map(|name| File::new(name, b"#")).collect();
    let findings = audit_sudoers::<80>(&files, &POLICY);
    let limit = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::LimitReached)
        .unwrap();
    assert_eq!(limit.place.map(|place| place.file), Some(64));

    let long = "a".repeat(600);
    check(
        &format!("Defaults badpass_message={long}"),
        &["high SDO-LIMIT 0:2"],
    );
    check(
        &format!("bob ALL=/opt/{long}"),
        &["low SDO-COMMAND-NOT-JUDGED 0:2"],
    );
}
