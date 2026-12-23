//! Every finding, present and absent, with severity and line.

mod common;

use common::{audit, findings, good_hash, z, GROUP, PASSWD, SHADOW};
use embedded_sec_account_file_audit::{
    audit_account_files, AccountFiles, FileInput, FileOrigin, FindingKind, MAX_FILE_LEN, MAX_LINES,
};

const NONE: [&str; 0] = [];

/// An account without problems. Its password is in shadow.
const USER: &str = "user:x:1000:1000::/home:/bin/sh\n";

/// Audits `USER` with this password field in shadow.
fn audit_shadow_password(field: &str) -> Vec<String> {
    audit(USER, &format!("user:{field}:19000:0:99999:7:::\n"), "")
}

#[test]
fn usual_files_have_no_findings() {
    assert_eq!(audit("", "", ""), NONE);
    assert_eq!(audit_shadow_password("*"), NONE);
}

#[test]
fn empty_passwords() {
    for (shell, severity) in [
        ("/bin/sh", "high"),
        ("", "high"),
        ("/opt/bin/nologin", "high"),
        ("/bin/false", "medium"),
        ("/sbin/nologin", "medium"),
    ] {
        let in_passwd = format!("user::1000:1000::/home:{shell}\n");
        assert_eq!(
            audit(&in_passwd, "", ""),
            [format!("{severity} AFA-PW-EMPTY passwd:3")]
        );
        let referring = format!("user:x:1000:1000::/home:{shell}\n");
        assert_eq!(
            audit(&referring, "user::19000:0:99999:7:::\n", ""),
            [format!("{severity} AFA-PW-EMPTY shadow:3")]
        );
    }
    // UID 0 is serious without a login shell too.
    assert_eq!(
        audit("toor::0:0::/:/bin/false\n", "", ""),
        ["high AFA-UID0 passwd:3", "high AFA-PW-EMPTY passwd:3"]
    );
}

#[test]
fn every_spelling_of_uid_0() {
    let expected = ["medium AFA-ID-NOT-PLAIN passwd:3", "high AFA-UID0 passwd:3"];
    for uid in ["", "00", "4294967296", "+0", "-0", " 0", "0x0", "0 "] {
        let line = format!("user:*:{uid}:1000::/:/bin/false\n");
        assert_eq!(audit(&line, "", ""), expected, "{uid:?}");
    }
    assert_eq!(
        audit("user:*:0:1000::/:/bin/false\n", "", ""),
        ["high AFA-UID0 passwd:3"]
    );
}

#[test]
fn root_without_uid_0() {
    assert_eq!(
        audit("root:*:1000:1000::/:/bin/false\n", "", ""),
        [
            "medium AFA-DUP-NAME passwd:3",
            "medium AFA-ROOT-UID passwd:3",
            "low AFA-PW-BOTH-FILES passwd:3",
        ]
    );
}

#[test]
fn duplicates_in_passwd() {
    let lines = "a:*:1000:1000::/:/bin/false\n\
                 b:*:1000:1000::/:/bin/false\n\
                 a:*:1001:1000::/:/bin/false\n";
    assert_eq!(
        audit(lines, "", ""),
        ["medium AFA-DUP-ID passwd:4", "medium AFA-DUP-NAME passwd:5"]
    );

    let files = AccountFiles::new(
        FileInput::Supplied(lines.as_bytes()),
        FileInput::Absent,
        FileInput::Absent,
    );
    let report = audit_account_files::<8>(&files, FileOrigin::ReleasedImage);
    assert!(report.contains(FindingKind::DuplicateId { first_line: 1 }));
    assert!(report.contains(FindingKind::DuplicateName { first_line: 1 }));
}

#[test]
fn duplicates_in_the_other_files() {
    assert_eq!(
        audit("", "daemon:*:19000:0:99999:7:::\n", ""),
        ["medium AFA-DUP-NAME shadow:3"]
    );
    assert_eq!(
        audit("", "", "a:x:1000:\nb:x:1000:\na:x:1001:\n"),
        ["low AFA-DUP-ID group:5", "medium AFA-DUP-NAME group:6"]
    );
}

#[test]
fn password_set_depends_on_the_origin() {
    assert_eq!(
        audit_shadow_password(&good_hash()),
        ["medium AFA-PW-SET shadow:3"]
    );
    let shadow = format!("root:{}:19000:0:99999:7:::\n", good_hash());
    let files = AccountFiles::new(
        FileInput::Supplied(b"root:x:0:0:root:/root:/bin/sh\n"),
        FileInput::Supplied(shadow.as_bytes()),
        FileInput::Supplied(GROUP.as_bytes()),
    );
    assert_eq!(
        findings(&files, FileOrigin::SingleDevice),
        ["info AFA-PW-SET shadow:1"]
    );
}

#[test]
fn hashes_that_everybody_can_read() {
    let hash = good_hash();
    assert_eq!(
        audit(&format!("user:{hash}:1000:1000::/home:/bin/sh\n"), "", ""),
        ["high AFA-PW-READABLE passwd:3", "medium AFA-PW-SET passwd:3"]
    );
    assert_eq!(
        audit(&format!("user:!{hash}:1000:1000::/home:/bin/sh\n"), "", ""),
        [
            "low AFA-PW-LOCKED-REST passwd:3",
            "medium AFA-PW-READABLE passwd:3",
        ]
    );
    assert_eq!(
        audit("", "", &format!("users:{hash}:100:\n")),
        ["medium AFA-PW-READABLE group:4"]
    );
}

#[test]
fn unrecognised_passwords_that_everybody_can_read() {
    // They may be in clear text.
    assert_eq!(
        audit("user:secret:1000:1000::/home:/bin/sh\n", "", ""),
        ["high AFA-PW-UNRECOGNISED passwd:3"]
    );
    assert_eq!(
        audit("", "", "users:secret:100:\n"),
        ["medium AFA-PW-UNRECOGNISED group:4"]
    );
}

#[test]
fn password_states_in_shadow() {
    for closed in ["*", "!", "!!", "!*", "*LK*", "NP", "*NP*"] {
        assert_eq!(audit_shadow_password(closed), NONE, "{closed}");
    }
    for locked in [format!("!{}", good_hash()), "!!old".into(), "*old".into()] {
        assert_eq!(
            audit_shadow_password(&locked),
            ["low AFA-PW-LOCKED-REST shadow:3"]
        );
    }
    for unknown in ["x", "secret", "$unknown$zzzz$zzzz", "$6$cut"] {
        assert_eq!(
            audit_shadow_password(unknown),
            ["medium AFA-PW-UNRECOGNISED shadow:3"]
        );
    }
}

#[test]
fn hash_schemes() {
    let cases = [
        (z(13), vec!["high AFA-HASH-WEAK shadow:3"]),
        // Looks locked, but musl accepts `!z` as the salt of a DES hash.
        (
            format!("!{}", z(12)),
            vec!["high AFA-HASH-WEAK shadow:3"],
        ),
        (
            format!("$1${}${}", z(8), z(22)),
            vec!["medium AFA-HASH-WEAK shadow:3"],
        ),
        (
            format!("$1${}${}", z(2), z(22)),
            vec![
                "medium AFA-HASH-WEAK shadow:3",
                "medium AFA-HASH-SALT shadow:3",
            ],
        ),
        (format!("$2b$10${}", z(53)), vec![]),
        (
            format!("$2b$09${}", z(53)),
            vec!["medium AFA-HASH-COST shadow:3"],
        ),
        (
            format!("$2b$20${}", z(53)),
            vec!["info AFA-HASH-NOT-MUSL shadow:3"],
        ),
        (
            format!("$6${}${}", z(16), z(86)),
            vec!["low AFA-HASH-COST shadow:3"],
        ),
        (
            format!("$6$rounds=4999${}${}", z(16), z(86)),
            vec!["medium AFA-HASH-COST shadow:3"],
        ),
        (
            format!("$y$zzz${}${}", z(22), z(43)),
            vec![
                "info AFA-HASH-COST-UNKNOWN shadow:3",
                "info AFA-HASH-NOT-MUSL shadow:3",
            ],
        ),
        (
            format!("$argon2id$v=19$m=19456,t=2,p=1${}${}", z(22), z(43)),
            vec!["low AFA-HASH-NOT-CRYPT shadow:3"],
        ),
    ];
    for (field, expected) in cases {
        let mut all = vec!["medium AFA-PW-SET shadow:3"];
        all.extend(expected);
        assert_eq!(audit_shadow_password(&field), all);
    }
}

#[test]
fn passwd_and_shadow_do_not_match() {
    assert_eq!(
        audit(USER, "", ""),
        ["medium AFA-NO-SHADOW-ENTRY passwd:3"]
    );
    assert_eq!(
        audit("", "ghost:*:19000:0:99999:7:::\n", ""),
        ["low AFA-NO-PASSWD-ENTRY shadow:3"]
    );
    // An unknown account is judged like one with a login shell.
    assert_eq!(
        audit("", "ghost::19000:0:99999:7:::\n", ""),
        [
            "low AFA-NO-PASSWD-ENTRY shadow:3",
            "high AFA-PW-EMPTY shadow:3",
        ]
    );
    assert_eq!(
        audit(
            "user:*:1000:1000::/home:/bin/sh\n",
            "user:*:19000:0:99999:7:::\n",
            ""
        ),
        ["low AFA-PW-BOTH-FILES passwd:3"]
    );
}

#[test]
fn numbers_in_shadow() {
    for numbers in ["-1:0:99999:7:::", "19000:0:99999:7::x:", "19000:0:99999:7::: "] {
        assert_eq!(
            audit(USER, &format!("user:*:{numbers}\n"), ""),
            ["medium AFA-SHADOW-NUMBER shadow:3"],
            "{numbers}"
        );
    }
    assert_eq!(audit(USER, "user:*:::::::\n", ""), NONE);

    let forced = format!("user:{}:0:0:99999:7:::\n", good_hash());
    assert_eq!(
        audit(USER, &forced, ""),
        ["medium AFA-PW-SET shadow:3", "info AFA-FORCED-CHANGE shadow:3"]
    );
    assert_eq!(audit(USER, "user:*:0:0:99999:7:::\n", ""), NONE);
}

#[test]
fn service_accounts() {
    let account = |uid: u32, shell: &str| {
        audit(&format!("svc:*:{uid}:1000::/:{shell}\n"), "", "")
    };
    let expected = ["low AFA-SERVICE-SHELL passwd:3"];
    assert_eq!(account(2, "/bin/sh"), expected);
    assert_eq!(account(999, "/bin/sh"), expected);
    assert_eq!(account(65_534, "/bin/sh"), expected);
    assert_eq!(account(999, ""), expected);
    assert_eq!(account(1000, "/bin/sh"), NONE);
    assert_eq!(account(999, "/usr/sbin/nologin"), NONE);
}

#[test]
fn privileged_groups() {
    for name in [
        "sudo", "admin", "disk", "kmem", "shadow", "staff", "docker", "lxd",
    ] {
        assert_eq!(
            audit("", "", &format!("{name}:x:500:root,user\n")),
            ["medium AFA-GROUP-MEMBER group:4"],
            "{name}"
        );
        assert_eq!(audit("", "", &format!("{name}:x:500:root\n")), NONE);
    }
    assert_eq!(audit("", "", "users:x:500:user\n"), NONE);
    // The GID counts, not the name: 10 is wheel, 0 is root.
    for gid in [10, 0] {
        assert_eq!(
            audit("", "", &format!("other:x:{gid}:user\n")),
            ["low AFA-DUP-ID group:4", "medium AFA-GROUP-MEMBER group:4"]
        );
        assert_eq!(
            audit(&format!("user:*:1000:{gid}::/:/bin/false\n"), "", ""),
            ["medium AFA-GROUP-PRIMARY passwd:3"]
        );
    }
    assert_eq!(
        audit("", "", "disk::500:\n"),
        ["low AFA-GROUP-PW-EMPTY group:4"]
    );
    assert_eq!(audit("", "", "users::500:\n"), NONE);
}

#[test]
fn reserved_ids() {
    for id in ["65535", "4294967294", "4294967295"] {
        assert_eq!(
            audit(&format!("user:*:{id}:1000::/:/bin/false\n"), "", ""),
            ["medium AFA-ID-RESERVED passwd:3"]
        );
        assert_eq!(
            audit("", "", &format!("users:x:{id}:\n")),
            ["medium AFA-ID-RESERVED group:4"]
        );
    }
}

#[test]
fn lines_that_are_not_entries() {
    let cases: [(&str, &[&str]); 5] = [
        ("# text\n# more\n", &["info AFA-COMMENT passwd:3"]),
        ("\n\n", &["info AFA-BLANK passwd:3"]),
        (
            "#user::1000:1000::/:/bin/sh\n",
            &[
                "medium AFA-COMMENTED-RECORD passwd:3",
                "high AFA-PW-EMPTY passwd:3",
            ],
        ),
        (
            "+\n",
            &["medium AFA-FIELDS passwd:3", "medium AFA-NIS passwd:3"],
        ),
        // For musl, an account with UID 0 and without a password.
        (
            "+::::::\n",
            &[
                "medium AFA-NIS passwd:3",
                "medium AFA-ID-NOT-PLAIN passwd:3",
                "high AFA-UID0 passwd:3",
                "high AFA-PW-EMPTY passwd:3",
            ],
        ),
    ];
    for (lines, expected) in cases {
        assert_eq!(audit(lines, "", ""), expected, "{lines:?}");
    }
}

#[test]
fn damaged_lines() {
    let cases = [
        ("user:*:1000:1000::/:/bin/false\0x\n", "high AFA-NUL"),
        ("user:*:1000:1000::/:/bin/false", "medium AFA-NO-NEWLINE"),
        ("user:*:1000\n", "medium AFA-FIELDS"),
        ("user\n", "medium AFA-FIELDS"),
        ("user:*:1000:1000::/:/bin/false:\n", "medium AFA-FIELDS"),
        (":*:1000:1000::/:/bin/false\n", "high AFA-NAME-EMPTY"),
        (" root:*:1000:1000::/:/bin/false\n", "low AFA-NAME-UNUSUAL"),
        (
            "a:*:1000:1000::/:/bin/false\r\nb:*:1001:1000::/:/bin/false\r\n",
            "medium AFA-CR",
        ),
    ];
    for (lines, expected) in cases {
        assert_eq!(
            audit(lines, "", ""),
            [format!("{expected} passwd:3")],
            "{lines:?}"
        );
    }
    assert_eq!(audit(USER, "user:*\n", ""), ["medium AFA-FIELDS shadow:3"]);
    assert_eq!(audit("", "", "users:x:500\n"), ["medium AFA-FIELDS group:4"]);
}

#[test]
fn missing_fields_do_not_hide_an_empty_password() {
    assert_eq!(
        audit("user:\n", "", ""),
        ["medium AFA-FIELDS passwd:3", "high AFA-PW-EMPTY passwd:3"]
    );
}

#[test]
fn line_length_limits() {
    let padded = |start: &str, padding: &str, end: &str, len: usize| {
        let fill = padding.repeat(len - start.len() - end.len());
        format!("{start}{fill}{end}\n")
    };
    // The last field of shadow may consist of digits.
    let shadow = |len| audit(USER, &padded("user:*:19000:0:99999:7:::", "1", "", len), "");
    assert_eq!(shadow(254), NONE);
    assert_eq!(shadow(255), ["medium AFA-LONG-LINE shadow:3"]);

    let passwd = |len| {
        let line = padded("user:*:1000:1000:", "z", ":/:/bin/false", len);
        audit(&line, "", "")
    };
    assert_eq!(passwd(1024), NONE);
    assert_eq!(passwd(1025), ["low AFA-LONG-LINE passwd:3"]);
}

#[test]
fn file_size_limits() {
    // PASSWD has 2 lines.
    let blank_lines = |count: usize| audit(&"\n".repeat(count), "", "");
    assert_eq!(blank_lines(MAX_LINES - 2), ["info AFA-BLANK passwd:3"]);
    assert_eq!(blank_lines(MAX_LINES - 1), ["high AFA-TOO-LARGE passwd"]);

    // "#", padding and newline fill the file up to `len`.
    let comment = |len: usize| audit(&format!("#{}\n", z(len - PASSWD.len() - 2)), "", "");
    assert_eq!(
        comment(MAX_FILE_LEN),
        ["low AFA-LONG-LINE passwd:3", "info AFA-COMMENT passwd:3"]
    );
    assert_eq!(comment(MAX_FILE_LEN + 1), ["high AFA-TOO-LARGE passwd"]);
}

#[test]
fn missing_files() {
    let passwd = FileInput::Supplied(PASSWD.as_bytes());
    let shadow = FileInput::Supplied(SHADOW.as_bytes());
    let group = FileInput::Supplied(GROUP.as_bytes());
    let empty = FileInput::Supplied(b"");
    let audit = |passwd, shadow, group| {
        let files = AccountFiles::new(passwd, shadow, group);
        findings(&files, FileOrigin::ReleasedImage)
    };

    assert_eq!(
        audit(FileInput::NotSupplied, shadow, group),
        ["high AFA-NOT-SUPPLIED passwd"]
    );
    assert_eq!(
        audit(passwd, FileInput::NotSupplied, group),
        ["medium AFA-NOT-SUPPLIED shadow"]
    );
    assert_eq!(
        audit(passwd, shadow, FileInput::NotSupplied),
        ["low AFA-NOT-SUPPLIED group"]
    );
    assert_eq!(
        audit(passwd, shadow, FileInput::Absent),
        ["info AFA-ABSENT group"]
    );
    assert_eq!(
        audit(passwd, FileInput::Absent, group),
        [
            "info AFA-ABSENT shadow",
            "medium AFA-NO-SHADOW-ENTRY passwd:1",
            "medium AFA-NO-SHADOW-ENTRY passwd:2",
        ]
    );
    assert_eq!(
        audit(FileInput::Absent, shadow, group),
        [
            "medium AFA-ABSENT passwd",
            "low AFA-NO-PASSWD-ENTRY shadow:1",
            "low AFA-NO-PASSWD-ENTRY shadow:2",
        ]
    );
    assert_eq!(
        audit(empty, empty, empty),
        [
            "medium AFA-NO-RECORDS passwd",
            "low AFA-NO-RECORDS shadow",
            "low AFA-NO-RECORDS group",
        ]
    );
}
