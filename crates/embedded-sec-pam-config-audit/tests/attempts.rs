//! Limits for failed attempts.

mod common;

use common::{auth, check, complete, expect, old, OTHER};

#[test]
fn no_limit() {
    for (line, expected) in [
        (
            "auth required pam_unix.so",
            vec!["medium PAM-ATTEMPTS-UNLIMITED 0:1"],
        ),
        // The server can have a limit.
        (
            "auth required pam_radius_auth.so",
            vec!["info PAM-ATTEMPTS-UNLIMITED 0:1"],
        ),
        // Nobody guesses a key.
        ("auth required pam_u2f.so", vec![]),
    ] {
        expect(&auth(line), &expected, line);
    }
}

#[test]
fn place_of_the_limit() {
    for (lines, expected) in [
        (
            "auth required pam_faillock.so preauth deny=5
auth sufficient pam_unix.so
auth required pam_faillock.so authfail deny=5
auth required pam_deny.so",
            vec![],
        ),
        // Nothing refuses a locked account that knows the password.
        (
            "auth sufficient pam_unix.so
auth required pam_faillock.so authfail deny=5
auth required pam_deny.so",
            vec!["medium PAM-ATTEMPTS-SKIPPED 0:2"],
        ),
        // Nothing counts.
        (
            "auth required pam_faillock.so preauth deny=5
auth required pam_unix.so",
            vec!["medium PAM-ATTEMPTS-UNCOUNTED 0:2"],
        ),
        // `requisite` ends the stack before the line that counts.
        (
            "auth required pam_faillock.so preauth deny=5
auth requisite pam_unix.so
auth required pam_faillock.so authfail deny=5",
            vec!["medium PAM-ATTEMPTS-UNCOUNTED 0:2"],
        ),
    ] {
        expect(&auth(lines), &expected, lines);
    }
}

#[test]
fn values_of_faillock() {
    for (values, expected) in [
        ("deny=5", vec![]),
        ("deny=100", vec![]),
        ("deny=101", vec!["low PAM-ATTEMPTS-MANY 0:1"]),
        ("deny=65535", vec!["low PAM-ATTEMPTS-MANY 0:1"]),
        ("deny=0", vec!["medium PAM-ATTEMPTS-OFF 0:1"]),
        // Kept in 16 bits, so this is a 0, too.
        ("deny=65536", vec!["medium PAM-ATTEMPTS-OFF 0:1"]),
        (
            "deny=5 fail_interval=0",
            vec!["medium PAM-ATTEMPTS-OFF 0:1"],
        ),
        // A sign is allowed, and the number ends at the `x`.
        ("deny=+0", vec!["medium PAM-ATTEMPTS-OFF 0:1"]),
        ("deny=0x5", vec!["medium PAM-ATTEMPTS-OFF 0:1"]),
        // Not accepted, so the earlier values stay.
        (
            "deny=5 fail_interval=never",
            vec!["low PAM-ATTEMPTS-VALUE 0:1"],
        ),
        (
            "deny=5 unlock_time=604801",
            vec!["low PAM-ATTEMPTS-VALUE 0:1"],
        ),
        ("deny=5 unlock_time=604800", vec![]),
        // The last value counts.
        ("deny=0 deny=5", vec![]),
        ("", vec!["info PAM-ATTEMPTS-FILE 0:1"]),
        (
            "deny=five",
            vec!["info PAM-ATTEMPTS-FILE 0:1", "low PAM-ATTEMPTS-VALUE 0:1"],
        ),
        ("deny=5 unlock_time=600", vec![]),
        ("deny=5 unlock_time=0", vec!["low PAM-ATTEMPTS-LOCKOUT 0:1"]),
        (
            "deny=5 unlock_time=never",
            vec!["low PAM-ATTEMPTS-LOCKOUT 0:1"],
        ),
        (
            "deny=5 even_deny_root",
            vec!["low PAM-ATTEMPTS-LOCKOUT 0:1"],
        ),
        ("deny=5 dir=/var/lib/a", vec![]),
        ("deny=5 dir=/tmp/a", vec!["medium PAM-ATTEMPTS-DIR 0:1"]),
    ] {
        let lines = format!(
            "auth required pam_faillock.so preauth {values}
auth sufficient pam_unix.so
auth required pam_faillock.so authfail deny=5
auth required pam_deny.so"
        );
        expect(&auth(&lines), &expected, values);
    }
}

#[test]
fn tally_of_old_versions() {
    for (values, expected) in [
        ("deny=5 unlock_time=600", vec![]),
        ("unlock_time=600", vec!["medium PAM-ATTEMPTS-OFF 0:1"]),
        ("deny=5", vec!["low PAM-ATTEMPTS-LOCKOUT 0:1"]),
        (
            "deny=5 unlock_time=600 root_unlock_time=60",
            vec!["low PAM-ATTEMPTS-LOCKOUT 0:1"],
        ),
        // Only `pam_faillock` knows the word.
        (
            "deny=5 unlock_time=never",
            vec!["low PAM-ATTEMPTS-LOCKOUT 0:1", "low PAM-ATTEMPTS-VALUE 0:1"],
        ),
        (
            "deny=5 unlock_time=600 onerr=succeed",
            vec!["low PAM-LIST-ERROR 0:1"],
        ),
        (
            "deny=5 unlock_time=600 file=/tmp/a",
            vec!["medium PAM-ATTEMPTS-DIR 0:1"],
        ),
    ] {
        let lines = format!("auth required pam_tally2.so {values}\nauth required pam_unix.so");
        let text = complete(&lines);
        expect(
            &check(&[("/etc/pam.d/app", text.as_str()), OTHER], &old(1, 3, 1)),
            &expected,
            values,
        );
    }
}
