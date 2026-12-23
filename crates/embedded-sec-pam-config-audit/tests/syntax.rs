//! Lines that Linux-PAM reads differently from what a reader expects, and limits.

mod common;

use common::{app, auth, check, complete, current, expect, old, OTHER};
use embedded_sec_pam_config_audit::{audit, File, FindingKind, Policy, Severity};

const UNLIMITED_1: &str = "medium PAM-ATTEMPTS-UNLIMITED 0:1";
const UNLIMITED_2: &str = "medium PAM-ATTEMPTS-UNLIMITED 0:2";

#[test]
fn unusual_but_right() {
    for lines in [
        "AUTH Required pam_unix.so",
        "-auth\t [required]   pam_unix.so # comment",
        "auth \\\n  required \\\n pam_unix.so",
        "auth [ success = ok default = bad ] pam_unix.so",
    ] {
        expect(&auth(lines), &[UNLIMITED_1], lines);
    }
}

#[test]
fn words_that_pam_does_not_know() {
    for (lines, expected) in [
        (
            "autth required pam_unix.so\nauth required pam_unix.so",
            vec!["high PAM-TYPE 0:1", "high PAM-STACK-CLOSED 0:1", UNLIMITED_2],
        ),
        // The failure of the wrong line is ignored.
        (
            "autth optional pam_unix.so\nauth required pam_unix.so",
            vec!["high PAM-TYPE 0:1", UNLIMITED_2],
        ),
        (
            "auth requried pam_unix.so",
            vec!["high PAM-CONTROL 0:1", "high PAM-STACK-CLOSED 0:1", UNLIMITED_1],
        ),
        // OpenPAM knows this word.
        (
            "auth binding pam_unix.so",
            vec!["high PAM-CONTROL 0:1", "high PAM-STACK-CLOSED 0:1", UNLIMITED_1],
        ),
        (
            "auth required\nauth required pam_unix.so",
            vec![
                "high PAM-MODULE-MISSING 0:1",
                "high PAM-STACK-CLOSED 0:1",
                UNLIMITED_2,
            ],
        ),
        // The module has no name that can be loaded, so nothing checks a password.
        (
            "auth required pam_unix",
            vec!["high PAM-STACK-CLOSED 0:1", "medium PAM-MODULE-NAME 0:1"],
        ),
        (
            "auth required pam_unix.so [a",
            vec!["high PAM-BRACKET 0:1", UNLIMITED_1],
        ),
    ] {
        expect(&auth(lines), &expected, lines);
    }
}

#[test]
fn text_that_ends_in_a_rule() {
    expect(
        &app("auth required pam_unix.so\nauth \\"),
        &["high PAM-LINE-OPEN 0:2"],
        "open",
    );
}

#[test]
fn rules_of_old_versions() {
    let joined = complete("auth required pam_unix.so \\\n");
    // 26 bytes before the argument.
    let long = |len: usize| {
        complete(&format!(
            "auth required pam_unix.so {}",
            "a".repeat(len - 26)
        ))
    };
    // A second line with nothing but a comment. Old versions read its end as a rule.
    let comment = |len: usize| {
        complete(&format!(
            "auth required pam_unix.so\n#{}",
            "a".repeat(len - 1)
        ))
    };
    // 28 bytes before the letters of the comment.
    let behind = |len: usize| {
        complete(&format!(
            "auth required pam_unix.so # {}",
            "a".repeat(len - 28)
        ))
    };
    for (text, policy, extra) in [
        (joined.clone(), old(1, 5, 3), Some("high PAM-LINE-JOINED 0:1")),
        (joined, old(1, 6, 0), None),
        (long(1024), old(1, 5, 3), Some("high PAM-LINE-LONG 0:1")),
        (long(1024), old(1, 6, 0), None),
        (long(1023), old(1, 5, 3), None),
        (comment(1024), old(1, 5, 3), Some("high PAM-LINE-LONG 0:2")),
        (comment(1024), old(1, 6, 0), None),
        (comment(1023), old(1, 5, 3), None),
        (behind(1024), old(1, 5, 3), Some("high PAM-LINE-LONG 0:1")),
        (behind(1023), old(1, 5, 3), None),
    ] {
        let mut expected = vec![UNLIMITED_1];
        expected.extend(extra);
        expect(
            &check(&[("/etc/pam.d/app", text.as_str()), OTHER], &policy),
            &expected,
            &text,
        );
    }
}

#[test]
fn characters() {
    expect(
        &app(&complete("auth required pam_unix.so").replace('\n', "\r\n")),
        // `pam_unix.so` with a carriage return is no module.
        &[
            "high PAM-LINE-END 0:1 x3",
            "high PAM-STACK-CLOSED 0:1",
            "high PAM-STACK-CLOSED 0:2",
        ],
        "carriage returns",
    );
    expect(
        &auth("auth required pam_unix.so # \u{202E}a\u{200B}"),
        &[UNLIMITED_1, "medium PAM-MISLEADING-CHAR 0:1 x2"],
        "direction and width",
    );
    let nul = format!(
        "{}\0auth sufficient pam_permit.so\n",
        complete("auth required pam_unix.so")
    );
    expect(&app(&nul), &[UNLIMITED_1, "high PAM-NUL-BYTE 0:4"], "NUL");
    expect(&app("a\0u\0t\0h\0"), &["high PAM-UTF16 0:1"], "UTF-16");
}

#[test]
fn nothing_to_judge() {
    expect(&check(&[], &current()), &["high PAM-NO-FILE"], "no file");
    expect(&app("# nothing\n"), &["medium PAM-FILE-EMPTY 0:1"], "empty");
}

#[test]
fn limit_of_entries() {
    let env = "auth required pam_env.so\n";
    let full = complete(&format!("{}auth required pam_unix.so", env.repeat(63)));
    expect(
        &app(&full),
        &["medium PAM-ATTEMPTS-UNLIMITED 0:64"],
        "64 entries",
    );
    let more = complete(&format!("{}auth required pam_unix.so", env.repeat(64)));
    expect(&app(&more), &["high PAM-LIMIT 0:1"], "65 entries");
}

#[test]
fn limits_of_texts() {
    let line = "auth required pam_unix.so\naccount required pam_unix.so\n";
    let session = "session required pam_unix.so\n#";
    let len = line.len() + session.len();
    let fill = |size: usize| format!("{line}{session}{}", "a".repeat(size - len));
    expect(&app(&fill(65_536)), &[UNLIMITED_1], "64 KiB");
    expect(&app(&fill(65_537)), &["high PAM-LIMIT 0:1"], "one byte more");

    let paths: Vec<String> = (0..65).map(|n| format!("/etc/pam.d/a{n}")).collect();
    let files: Vec<File<'_>> = paths
        .iter()
        .map(|path| File::new(path, b"password required pam_deny.so\n"))
        .collect();
    for (count, is_cut) in [(64, false), (65, true)] {
        let findings = audit::<8>(&files[..count], &current());
        assert_eq!(
            findings.contains(FindingKind::LimitReached),
            Some(is_cut),
            "{count}"
        );
        let highest = if is_cut { Severity::High } else { Severity::Low };
        // `other` is missing.
        assert_eq!(findings.highest_severity(), Some(highest));
    }
}

#[test]
fn limit_of_services_in_one_file() {
    let line = |n: usize| format!("a{n} password required pam_deny.so\n");
    let other = "other auth required pam_deny.so\n";
    let full: String = (0..63).map(line).collect::<String>() + other;
    expect(
        &check(&[("/etc/pam.conf", full.as_str())], &current()),
        &[],
        "64 services",
    );
    let more: String = (0..64).map(line).collect::<String>() + other;
    expect(
        &check(&[("/etc/pam.conf", more.as_str())], &current()),
        // The last service was not read.
        &["high PAM-LIMIT 0:65", "low PAM-OTHER-MISSING"],
        "65 services",
    );
}

#[test]
fn depth_of_includes() {
    // `a0` includes `a1` and so on. The last one has the check.
    let chain = |count: usize| {
        let texts: Vec<(String, String)> = (0..count)
            .map(|n| {
                let text = if n + 1 == count {
                    "auth required pam_u2f.so\n".to_string()
                } else {
                    format!("auth include a{}\n", n + 1)
                };
                (format!("/etc/pam.d/a{n}"), text)
            })
            .collect();
        let mut files: Vec<(&str, &str)> = texts
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        files.push(OTHER);
        check(&files, &current())
    };
    // `a0` has no other types.
    let missing = ["info PAM-STACK-MISSING 0:1", "low PAM-STACK-MISSING 0:1"];
    expect(&chain(16), &missing, "16 texts");
    // The 17th is not opened as a part of `a0`. It is judged alone.
    expect(
        &chain(17),
        &[
            "high PAM-LIMIT 0:1",
            "info PAM-STACK-MISSING 0:1",
            "low PAM-STACK-MISSING 0:1",
        ],
        "17 texts",
    );
}

#[test]
fn a_policy_without_facts() {
    let text = complete("auth required pam_unix.so");
    expect(
        &check(&[("/etc/pam.d/app", text.as_str())], &Policy::new()),
        &[UNLIMITED_1, "medium PAM-OTHER-MISSING"],
        "nothing known",
    );
}
