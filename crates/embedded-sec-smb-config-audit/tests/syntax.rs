//! Lines, names and sections.

mod common;

use common::{check_global, check_share, list, run, samba, POLICY, QUIET, SHARE};
use embedded_sec_smb_config_audit::{audit, FindingKind};

#[test]
fn names() {
    check_share(
        &POLICY,
        &[
            ("log level = 1", &[]),
            ("raed only = yes", &["medium SMB-NAME-UNKNOWN 10"]),
            ("\"read only\" = yes", &["medium SMB-NAME-UNKNOWN 10"]),
            ("interfaces = lo", &["medium SMB-WRONG-SECTION 10"]),
            ("fruit:model = x", &["info SMB-MODULE-OPTION 10"]),
            ("only user = yes", &["medium SMB-NAME-REMOVED 10"]),
        ],
    );
    check_global(
        &samba(4, 13, 0),
        &[("server smb encrypt = off", &["medium SMB-NAME-TOO-NEW 7"])],
    );
}

#[test]
fn lines() {
    check_share(
        &POLICY,
        &[
            ("# guest ok = yes\n  ; guest ok = yes", &[]),
            ("read only = yes # no", &["medium SMB-COMMENT-IN-VALUE 10"]),
            ("just words", &["medium SMB-LINE-UNCLEAR 10"]),
            (
                "read only = yes \\\nguest ok = yes",
                &["medium SMB-VALUE-UNCLEAR 10", "medium SMB-LINE-JOINED 10"],
            ),
            // Blanks behind the backslash change nothing.
            (
                "read only = yes \\ \t\nguest ok = yes",
                &["medium SMB-VALUE-UNCLEAR 10", "medium SMB-LINE-JOINED 10"],
            ),
            // Values may go on in the next line.
            ("invalid users = bob \\\n  carol", &[]),
            ("read only = yes\r", &["low SMB-CARRIAGE-RETURN 10"]),
            (
                "read only = yes \u{202E}",
                &["medium SMB-VALUE-UNCLEAR 10", "medium SMB-MISLEADING-CHAR 10"],
            ),
            (
                "a\0b = 1",
                &["medium SMB-NAME-UNKNOWN 10", "high SMB-NUL-BYTE 10"],
            ),
        ],
    );
}

#[test]
fn repeated() {
    check_share(
        &POLICY,
        &[
            ("read only = yes\nREADONLY = no", &["low SMB-REPEATED 11"]),
            ("read only = yes\nread only = True", &[]),
            ("read only = yes\nwritable = no", &[]),
            (
                "read only = yes\nwritable = yes",
                &["medium SMB-READ-WRITE-CONFLICT 11"],
            ),
            ("[DATA]\nread only = yes", &["low SMB-SECTION-REPEATED 10"]),
            // Another name because of the blank.
            (
                "[da ta]\nguest ok = yes",
                &["medium SMB-GUEST-UNMAPPED 11", "low SMB-PATH-MISSING 10"],
            ),
        ],
    );
}

#[test]
fn sections() {
    check_share(
        &POLICY,
        &[(
            "[x",
            &[
                "high SMB-SECTION-UNCLEAR 10",
                "low SMB-PATH-MISSING 10",
                "info SMB-ANY-USER 10",
            ],
        )],
    );
    // Another name for `[global]`.
    let text = format!("[ Globals ]\n{QUIET}{SHARE}");
    assert_eq!(list(&text, &POLICY), [""; 0]);
    // Without a header the settings are global ones.
    let text = format!("{QUIET}{SHARE}");
    assert_eq!(list(&text, &POLICY), ["medium SMB-BEFORE-SECTION 1"]);
    assert_eq!(run(&text, &POLICY).iter().next().map(|finding| finding.count), Some(5));
}

#[test]
fn configuration_from_elsewhere() {
    check_share(
        &POLICY,
        &[
            ("include = /etc/samba/x.conf", &["high SMB-NOT-SEEN 10"]),
            (
                "include = /etc/samba/%m.conf",
                &["high SMB-NOT-SEEN 10", "medium SMB-INCLUDE-BY-CLIENT 10"],
            ),
            ("copy = other", &["high SMB-NOT-SEEN 10"]),
        ],
    );
    check_global(
        &POLICY,
        &[
            ("config file = /etc/samba/x.conf", &["high SMB-NOT-SEEN 7"]),
            ("config backend = registry", &["high SMB-NOT-SEEN 7"]),
            ("config backend = file", &[]),
            ("registry shares = yes", &["high SMB-NOT-SEEN 7"]),
            ("registry shares = no", &[]),
        ],
    );
}

#[test]
fn unusual_texts() {
    let empty = [
        "low SMB-EMPTY -",
        "info SMB-NO-SHARES -",
        "low SMB-SIGNING -",
        "info SMB-ANONYMOUS -",
        "high SMB-EVERYWHERE -",
        "info SMB-NETBIOS -",
    ];
    assert_eq!(list("", &POLICY), empty);
    assert_eq!(list("# nothing\n", &POLICY), empty);
    assert_eq!(list("[\0g\0", &POLICY), ["high SMB-UTF16 -"]);
    let text = format!("\u{FEFF}[global]\n{QUIET}{SHARE}");
    assert_eq!(list(&text, &POLICY), ["medium SMB-BYTE-ORDER-MARK 1"]);
}

#[test]
fn number_of_shares_is_limited() {
    let mut text = format!("[global]\n{QUIET}");
    for share in 0..64 {
        text += &format!("[s{share}]\npath = /srv/{share}\nvalid users = alice\n");
    }
    assert_eq!(list(&text, &POLICY), [""; 0]);
    text += "[one more]\npath = /\n";
    // 6 lines, then 3 for each share.
    assert_eq!(list(&text, &POLICY), ["high SMB-TOO-MANY-SHARES 199"]);
}

#[test]
fn a_full_list_is_visible() {
    let findings = audit::<1>(b"", &POLICY);
    assert_eq!((findings.len(), findings.dropped()), (1, 5));
    assert_eq!(findings.contains(FindingKind::NoSettings), Some(true));
    assert_eq!(findings.contains(FindingKind::Everywhere), None);
    let severity = findings.highest_severity().map(|severity| severity.to_string());
    assert_eq!(severity.as_deref(), Some("high"));
}
