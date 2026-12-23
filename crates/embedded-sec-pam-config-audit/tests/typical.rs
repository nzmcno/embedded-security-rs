//! Whole sets of files in the way distributions and the manual of `pam_faillock` write
//! them. The texts were written for these tests, after the structure of such files.

mod common;

use common::{app, auth, check, current, expect, old, OTHER};

#[test]
fn debian() {
    let sshd = "\
@include common-auth
account required pam_nologin.so
@include common-account
session required pam_loginuid.so
@include common-session
@include common-password
";
    let auth = "\
auth [success=1 default=ignore] pam_unix.so nullok
auth requisite pam_deny.so
auth required pam_permit.so
auth optional pam_cap.so
";
    let account = "\
account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so
account requisite pam_deny.so
account required pam_permit.so
";
    let session = "\
session [default=1] pam_permit.so
session requisite pam_deny.so
session required pam_permit.so
session required pam_unix.so
session optional pam_systemd.so
";
    let password = "\
password [success=1 default=ignore] pam_unix.so obscure yescrypt
password requisite pam_deny.so
password required pam_permit.so
";
    let other = "\
@include common-auth
@include common-account
@include common-password
@include common-session
";
    expect(
        &check(
            &[
                ("/etc/pam.d/sshd", sshd),
                ("/etc/pam.d/common-auth", auth),
                ("/etc/pam.d/common-account", account),
                ("/etc/pam.d/common-session", session),
                ("/etc/pam.d/common-password", password),
                ("/etc/pam.d/other", other),
            ],
            &old(1, 5, 3),
        ),
        &[
            "low PAM-INCLUDE-DEBIAN 0:1 x4",
            "low PAM-INCLUDE-DEBIAN 5:1 x4",
            "medium PAM-ATTEMPTS-UNLIMITED 1:1 x2",
            "medium PAM-EMPTY-PASSWORD 1:1",
        ],
        "Debian",
    );
}

#[test]
fn fedora() {
    let sshd = "\
auth substack password-auth
auth include postlogin
account required pam_sepermit.so
account required pam_nologin.so
account include password-auth
password include password-auth
session include password-auth
";
    let password_auth = "\
auth required pam_env.so
auth required pam_faillock.so preauth silent deny=4
auth sufficient pam_unix.so
auth required pam_faillock.so authfail deny=4
auth required pam_deny.so
account required pam_faillock.so
account required pam_unix.so
password requisite pam_pwquality.so
password sufficient pam_unix.so yescrypt shadow use_authtok
password required pam_deny.so
session required pam_unix.so
";
    expect(
        &check(
            &[
                ("/etc/pam.d/sshd", sshd),
                ("/etc/pam.d/password-auth", password_auth),
                ("/etc/pam.d/postlogin", "session optional pam_umask.so silent\n"),
                OTHER,
            ],
            &current(),
        ),
        &[],
        "Fedora",
    );
}

#[test]
fn arch() {
    expect(
        &auth(
            "auth required pam_faillock.so preauth
-auth [success=2 default=ignore] pam_systemd_home.so
auth [success=1 default=bad] pam_unix.so try_first_pass nullok
auth [default=die] pam_faillock.so authfail
auth optional pam_permit.so
auth required pam_env.so
auth required pam_faillock.so authsucc",
        ),
        &[
            "info PAM-ATTEMPTS-FILE 0:1",
            "info PAM-ATTEMPTS-FILE 0:4",
            "info PAM-ATTEMPTS-FILE 0:7",
            "medium PAM-EMPTY-PASSWORD 0:3",
        ],
        "Arch",
    );
}

#[test]
fn small_systems() {
    for lines in [
        // Yocto, `login` with its `common-auth`.
        "auth requisite pam_securetty.so
auth requisite pam_nologin.so
auth [success=1 default=ignore] pam_unix.so nullok_secure
auth requisite pam_deny.so
auth required pam_permit.so",
        // Alpine, `base-auth`.
        "auth required pam_env.so
auth required pam_nologin.so successok
auth required pam_unix.so nullok",
    ] {
        expect(
            &auth(lines),
            &[
                "medium PAM-ATTEMPTS-UNLIMITED 0:3",
                "medium PAM-EMPTY-PASSWORD 0:3",
            ],
            lines,
        );
    }
}

#[test]
fn manual_of_faillock() {
    for lines in [
        "auth required pam_securetty.so
auth required pam_env.so
auth required pam_nologin.so
auth [success=1 default=bad] pam_unix.so
auth [default=die] pam_faillock.so authfail deny=4
auth sufficient pam_faillock.so authsucc deny=4
auth required pam_deny.so",
        "auth required pam_securetty.so
auth required pam_env.so
auth required pam_nologin.so
auth required pam_faillock.so preauth deny=4
auth sufficient pam_unix.so
auth [default=die] pam_faillock.so authfail deny=4
auth required pam_deny.so",
    ] {
        expect(&auth(lines), &[], lines);
    }
}

#[test]
fn su() {
    expect(
        &check(
            &[
                (
                    "/etc/pam.d/su",
                    "auth sufficient pam_rootok.so
auth required pam_unix.so
account sufficient pam_rootok.so
account required pam_unix.so
session required pam_unix.so
",
                ),
                OTHER,
            ],
            &current(),
        ),
        &[
            "info PAM-STACK-CONDITION 0:1",
            "info PAM-STACK-CONDITION 0:3",
            "medium PAM-ATTEMPTS-UNLIMITED 0:2",
        ],
        "su",
    );
}

#[test]
fn a_device_that_lets_everybody_in() {
    expect(
        &app(
            "auth sufficient pam_permit.so
account sufficient pam_permit.so
password sufficient pam_permit.so
session optional pam_permit.so
",
        ),
        &["high PAM-STACK-OPEN 0:1", "medium PAM-STACK-OPEN 0:2"],
        "pam_permit",
    );
}
