//! Guests, users, paths and links.

mod common;

use common::{check, check_share, list, POLICY, QUIET};

/// Guests get in. The header of the share is line 8, its path line 9.
fn check_guests(cases: &[common::Case<'_>]) {
    let before = format!("[global]\n{QUIET}map to guest = Bad User\n[data]\npath = /srv/a\n");
    check(&before, "", &POLICY, cases);
}

#[test]
fn guests() {
    check_guests(&[
        ("guest ok = yes", &["medium SMB-GUEST-READ 10"]),
        ("guest ok = yes\nread only = no", &["high SMB-GUEST-WRITE 10"]),
        ("public = yes\nwritable = yes", &["high SMB-GUEST-WRITE 10"]),
        (
            "guest ok = yes\nread only = yes\nwrite ok = yes",
            &["medium SMB-READ-WRITE-CONFLICT 12", "high SMB-GUEST-WRITE 10"],
        ),
        (
            "guest ok = yes\nread only = perhaps",
            &["medium SMB-VALUE-UNCLEAR 11", "high SMB-GUEST-WRITE 10"],
        ),
        (
            "guest ok = yes\nwrite list = alice, Nobody",
            &["high SMB-GUEST-WRITE 10"],
        ),
        (
            "guest ok = maybe",
            &["medium SMB-VALUE-UNCLEAR 10", "medium SMB-GUEST-READ 10"],
        ),
        (
            "guest ok = yes\nvalid users = alice",
            &["low SMB-GUEST-RESTRICTED 10"],
        ),
        (
            "guest ok = yes\nvalid users = alice nobody",
            &["medium SMB-GUEST-READ 10"],
        ),
        (
            "guest ok = yes\nvalid users = %U",
            &["medium SMB-GUEST-READ 10", "medium SMB-USERS-UNLIMITED 11"],
        ),
        (
            "guest ok = yes\nvalid users = @NoGroup",
            &["medium SMB-GUEST-READ 10"],
        ),
        // A client without a name may be another user than `nobody`.
        (
            "guest ok = yes\ninvalid users = nobody\nread only = no",
            &["high SMB-GUEST-WRITE 10"],
        ),
        // Quotes make the value a wrong one.
        (
            "guest ok = \"no\"",
            &["medium SMB-VALUE-UNCLEAR 10", "medium SMB-GUEST-READ 10"],
        ),
        (
            "guest ok = yes\nhosts allow = 192.168.1.",
            &["low SMB-GUEST-READ 10"],
        ),
        (
            "guest ok = yes\nforce user = root",
            &["medium SMB-GUEST-READ 10", "high SMB-FORCE-ROOT 11"],
        ),
        (
            "guest ok = yes\nprintable = yes",
            &["low SMB-GUEST-PRINT 10"],
        ),
        // Opens the share alone, against the manual page.
        ("guest only = yes", &["medium SMB-GUEST-READ 10"]),
        (
            "guest ok = no\nguest only = yes\nread only = no",
            &["high SMB-GUEST-WRITE 11"],
        ),
        ("guest ok = yes\navailable = no", &["info SMB-SHARE-OFF 8"]),
        ("guest ok = yes\n-valid = no", &["info SMB-SHARE-OFF 8"]),
    ]);
}

#[test]
fn guests_without_mapping() {
    let before = format!("[global]\n{QUIET}[data]\npath = /srv/a\n");
    check(
        &before,
        "",
        &POLICY,
        &[
            // Clients without a name get in all the same.
            ("guest ok = yes", &["medium SMB-GUEST-UNMAPPED 9"]),
            (
                "guest ok = yes\nread only = no",
                &["high SMB-GUEST-UNMAPPED 9"],
            ),
            (
                "guest ok = yes\nvalid users = alice",
                &["low SMB-GUEST-RESTRICTED 9"],
            ),
        ],
    );
}

#[test]
fn defaults_behind_a_share_do_not_count_for_it() {
    let text = format!(
        "[global]\n{QUIET}map to guest = bad user\n\
         [a]\npath = /srv/a\nvalid users = alice\n\
         [global]\nguest ok = yes\nread only = no\n[b]\npath = /srv/b\n"
    );
    assert_eq!(
        list(&text, &POLICY),
        [
            "low SMB-SECTION-REPEATED 11",
            "high SMB-GUEST-WRITE 12",
            "medium SMB-GLOBAL-LATE 8"
        ]
    );
    // The later line does not close the share.
    let text = format!(
        "[global]\n{QUIET}guest ok = yes\nmap to guest = bad user\n\
         [a]\npath = /srv/a\n[global]\nguest ok = no\n"
    );
    assert_eq!(
        list(&text, &POLICY),
        [
            "low SMB-REPEATED 12",
            "low SMB-SECTION-REPEATED 11",
            "medium SMB-GUEST-READ 7",
            "medium SMB-GLOBAL-LATE 9"
        ]
    );
}

#[test]
fn defaults_from_global() {
    let text = format!(
        "[global]\n{QUIET}guest ok = yes\nmap to guest = bad user\n\
         [a]\npath = /srv/a\n[b]\npath = /srv/b\nguest ok = no\n"
    );
    assert_eq!(
        list(&text, &POLICY),
        ["medium SMB-GUEST-READ 7", "info SMB-ANY-USER 11"]
    );
    let share = common::run(&text, &POLICY).iter().next().map(|finding| finding.share);
    assert_eq!(share, Some(Some(9)));
}

#[test]
fn homes() {
    let homes = |global: &str, own: &str| {
        list(&format!("[global]\n{QUIET}{global}\n[Homes]\n{own}\n"), &POLICY)
    };
    assert_eq!(homes("", "valid users = %S"), [""; 0]);
    assert_eq!(homes("", ""), ["low SMB-HOMES-OPEN 8"]);
    assert_eq!(homes("", "valid users = %u"), ["medium SMB-USERS-UNLIMITED 9"]);
    assert_eq!(
        homes("map to guest = bad user", "guest ok = yes"),
        ["high SMB-GUEST-HOMES 9", "low SMB-HOMES-OPEN 8"]
    );
}

#[test]
fn users() {
    let before = format!("[global]\n{QUIET}[data]\npath = /srv/a\n");
    check(
        &before,
        "",
        &POLICY,
        &[
            ("", &["info SMB-ANY-USER 7"]),
            ("valid users =", &["info SMB-ANY-USER 7"]),
            ("valid users = @staff", &[]),
            // Outside `[homes]` it is the name of the share.
            ("valid users = %S", &[]),
            ("valid users = %G", &["medium SMB-USERS-UNLIMITED 9"]),
            (
                "valid users = alice\nadmin users = alice",
                &["medium SMB-ADMIN-USERS 10"],
            ),
            (
                "valid users = alice\nforce user = root",
                &["medium SMB-FORCE-ROOT 10"],
            ),
            (
                "valid users = alice\ngroup = +root",
                &["low SMB-FORCE-ROOT 10"],
            ),
        ],
    );
}

#[test]
fn paths() {
    let before = format!("[global]\n{QUIET}[data]\nvalid users = alice\n");
    check(
        &before,
        "",
        &POLICY,
        &[
            ("", &["low SMB-PATH-MISSING 7"]),
            ("path = /mnt/usb", &[]),
            ("path = /", &["high SMB-PATH-SYSTEM 9"]),
            ("directory = \"/etc\"", &["high SMB-PATH-SYSTEM 9"]),
            ("path = /srv/../etc", &["high SMB-PATH-SYSTEM 9"]),
            ("path = /usr/share", &["medium SMB-PATH-SYSTEM 9"]),
            ("path = srv/a", &["medium SMB-PATH-UNCLEAR 9"]),
            ("path = /%S", &["medium SMB-PATH-UNCLEAR 9"]),
            ("path = /srv/%U", &["low SMB-PATH-BY-CLIENT 9"]),
            ("path = /tmp\nprintable = yes", &[]),
        ],
    );
    let text = format!(
        "[global]\n{QUIET}root directory = /srv\n[data]\nvalid users = alice\npath = /etc\n"
    );
    assert_eq!(list(&text, &POLICY), [""; 0]);
}

#[test]
fn links() {
    check_share(
        &POLICY,
        &[
            ("wide links = yes", &["low SMB-NO-EFFECT 10"]),
            ("wide links = yes\nfollow symlinks = no", &[]),
            ("wide links = no", &[]),
        ],
    );
    let share = "[data]\npath = /srv/a\nvalid users = alice\nwide links = yes\n";
    let global = format!("[global]\n{QUIET}");
    check(
        &global,
        share,
        &POLICY,
        &[
            ("unix extensions = no", &["medium SMB-LINKS-OUTSIDE 11"]),
            (
                "allow insecure wide links = yes",
                &["low SMB-LINKS-ALLOWED 7", "medium SMB-LINKS-OUTSIDE 11"],
            ),
        ],
    );
    check(
        &global,
        &format!("{share}writable = yes\n"),
        &POLICY,
        &[("unix extensions = no", &["high SMB-LINKS-OUTSIDE 11"])],
    );
}

#[test]
fn files() {
    check_share(
        &POLICY,
        &[
            ("create mask = 0777", &["low SMB-WORLD-WRITABLE 10"]),
            ("create mask = 0744", &[]),
            ("directory mode = 0002", &["low SMB-WORLD-WRITABLE 10"]),
            ("force create mode = 4755", &["medium SMB-SET-ID 10"]),
            ("create mask = 0999", &["medium SMB-VALUE-UNCLEAR 10"]),
            ("vfs objects = recycle", &["info SMB-MODULES 10"]),
            ("magic script = run.sh", &["medium SMB-MAGIC-SCRIPT 10"]),
            (
                "magic script = run.sh\nread only = no",
                &["high SMB-MAGIC-SCRIPT 10"],
            ),
        ],
    );
}
