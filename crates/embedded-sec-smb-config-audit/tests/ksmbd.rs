//! What ksmbd reads in another way than Samba.

mod common;

use common::{check, ksmbd, list, policy};
use embedded_sec_smb_config_audit::{Policy, Program};

/// Gives no finding with 3.5.7. The next line is line 10.
const QUIET: &str = "\
[global]
server signing = mandatory
smb3 encryption = mandatory
restrict anonymous = 2
interfaces = br-lan
bind interfaces only = yes
[data]
path = /srv/a
valid users = alice
";

#[test]
fn names() {
    check(
        QUIET,
        "",
        &ksmbd(3, 5, 7),
        &[
            ("", &[]),
            ("deadtime = 5", &[]),
            ("hosts allow = 192.168.1.", &["medium SMB-NAME-OF-SAMBA 10"]),
            ("public = yes", &["medium SMB-NAME-OF-SAMBA 10"]),
            ("include = /etc/x.conf", &["medium SMB-NAME-OF-SAMBA 10"]),
            ("log level = 3", &["info SMB-NAME-OF-SAMBA 10"]),
            ("raed only = yes", &["medium SMB-NAME-UNKNOWN 10"]),
            // Letter case does not matter, blanks do.
            ("Read Only = yes", &[]),
            ("readonly = yes", &["medium SMB-NAME-SPELLING 10"]),
            ("read  only = no", &["medium SMB-NAME-SPELLING 10"]),
            ("guestok = yes", &["medium SMB-NAME-SPELLING 10"]),
            ("smb3 encryption = mandatory", &["medium SMB-WRONG-SECTION 10"]),
        ],
    );
}

#[test]
fn values() {
    check(
        QUIET,
        "",
        &ksmbd(3, 5, 7),
        &[
            ("read only = yes # comment", &[]),
            ("read only = yes;", &[]),
            ("read only =", &[]),
            // The first path counts.
            ("path = /etc", &["low SMB-REPEATED 10"]),
            ("[DATA]", &["info SMB-SECTION-REPEATED 10"]),
            (
                "writable = yes\nread only = yes",
                &["medium SMB-READ-WRITE-CONFLICT 10"],
            ),
            // The list of users does not count for guests.
            (
                "guest ok = yes\nwriteable = yes",
                &["high SMB-GUEST-WRITE 10"],
            ),
            (
                "[ global ]",
                &["high SMB-SECTION-UNCLEAR 10", "info SMB-SECTION-REPEATED 10"],
            ),
            (
                "[globals]\npath = /srv/b\nvalid users = bob",
                &["high SMB-SECTION-UNCLEAR 10"],
            ),
            ("follow symlinks = yes", &[]),
            // There is no continuation.
            ("read only = yes \\", &["medium SMB-VALUE-UNCLEAR 10", "medium SMB-LINE-JOINED 10"]),
        ],
    );
}

#[test]
fn guests_need_no_mapping() {
    check(
        QUIET,
        "",
        &ksmbd(3, 5, 7),
        &[
            (
                "[x]\npath = /srv/x\nguest ok = yes\nwrite ok = yes",
                &["high SMB-GUEST-WRITE 12"],
            ),
            (
                "[x]\npath = /srv/x\nguest ok = yes\nguest account = root",
                &["high SMB-GUEST-ROOT 13", "medium SMB-GUEST-READ 12"],
            ),
        ],
    );
}

#[test]
fn versions() {
    let before = ["medium SMB-BIND-IGNORED 5", "high SMB-EVERYWHERE -"];
    assert_eq!(list(QUIET, &ksmbd(3, 5, 7)), [""; 0]);
    assert_eq!(list(QUIET, &ksmbd(3, 5, 4)), [""; 0]);
    assert_eq!(list(QUIET, &ksmbd(3, 5, 3)), before);
    assert_eq!(list(QUIET, &policy(Program::Ksmbd(None))), before);
    // Up to 3.5.2 the order was not fixed, so the share may be writable.
    let text = format!("{QUIET}read only = yes\nwritable = yes\nguest ok = yes\n");
    let last = |policy: &Policy<'_>| list(&text, policy).pop();
    assert_eq!(
        last(&ksmbd(3, 5, 2)).as_deref(),
        Some("high SMB-GUEST-WRITE 12")
    );
    assert_eq!(
        last(&ksmbd(3, 5, 7)).as_deref(),
        Some("medium SMB-GUEST-READ 12")
    );
}

/// `read only` counts before `writable`, also if it is a default from `[global]`.
#[test]
fn defaults_from_global() {
    check(
        "\
[global]
server signing = mandatory
smb3 encryption = mandatory
restrict anonymous = 2
interfaces = br-lan
bind interfaces only = yes
",
        "[data]\npath = /srv/a\nguest ok = yes\nwritable = no\n",
        &ksmbd(3, 5, 7),
        &[
            ("", &["medium SMB-GUEST-READ 10"]),
            (
                "read only = no",
                &["medium SMB-READ-WRITE-CONFLICT 11", "high SMB-GUEST-WRITE 10"],
            ),
        ],
    );
}

#[test]
fn protocols_and_links() {
    let share = "[data]\npath = /srv/a\nvalid users = alice\nfollow symlinks = yes\n";
    check(
        "\
[global]
server signing = mandatory
smb3 encryption = mandatory
restrict anonymous = 2
interfaces = br-lan
bind interfaces only = yes
",
        share,
        &ksmbd(3, 5, 7),
        &[
            ("server min protocol = SMB2_10", &[]),
            ("server min protocol = NT1", &["medium SMB-VALUE-UNCLEAR 7"]),
            ("server max protocol = SMB2_10", &["medium SMB-NO-SMB3 7"]),
            ("tcp port = 1445", &["info SMB-PORT 7"]),
            ("allow insecure wide links = yes", &["medium SMB-LINKS-OUTSIDE 11"]),
        ],
    );
}
