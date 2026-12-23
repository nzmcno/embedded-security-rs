//! Ways through a stack.

mod common;

use common::{app, auth, check, complete, current, expect, OTHER};

/// `pam_unix` without a limit of attempts gives this in line `$line` of the text.
macro_rules! unlimited {
    ($line:literal) => {
        concat!("medium PAM-ATTEMPTS-UNLIMITED 0:", $line)
    };
}

#[test]
fn a_required_check() {
    expect(
        &auth("auth required pam_unix.so"),
        &[unlimited!(1)],
        "one check",
    );
    // Two checks, of which one is enough.
    expect(
        &auth("auth sufficient pam_unix.so\nauth required pam_u2f.so"),
        &[unlimited!(1)],
        "two checks",
    );
}

#[test]
fn open_stacks() {
    for (lines, expected) in [
        (
            "auth sufficient pam_unix.so\nauth required pam_permit.so",
            vec!["high PAM-STACK-OPEN 0:2", unlimited!(1)],
        ),
        // `preauth` says yes, and nothing refuses after a wrong password.
        (
            "auth required pam_faillock.so preauth deny=5\nauth sufficient pam_unix.so",
            vec![
                "high PAM-STACK-OPEN 0:1",
                "medium PAM-ATTEMPTS-UNCOUNTED 0:2",
            ],
        ),
        (
            "auth required pam_securetty.so\nauth sufficient pam_unix.so",
            vec!["high PAM-STACK-OPEN 0:1", unlimited!(2)],
        ),
        // The jump also follows a failure.
        (
            "auth [default=1] pam_unix.so\nauth required pam_deny.so\nauth required pam_permit.so",
            vec!["high PAM-STACK-OPEN 0:3", unlimited!(1)],
        ),
        (
            "auth required pam_u2f.so alwaysok",
            vec!["high PAM-STACK-OPEN 0:1", "medium PAM-FACTOR-OFF 0:1"],
        ),
    ] {
        expect(&auth(lines), &expected, lines);
    }
}

#[test]
fn conditions_depend_on_who_starts_the_program() {
    let text = complete("auth sufficient pam_rootok.so\nauth required pam_unix.so");
    for (path, severity) in [
        ("/etc/pam.d/su", "info"),
        ("/etc/pam.d/sshd", "high"),
        ("/etc/pam.d/app", "medium"),
    ] {
        let condition = format!("{severity} PAM-STACK-CONDITION 0:1");
        expect(
            &check(&[(path, text.as_str()), OTHER], &current()),
            &[condition.as_str(), unlimited!(2)],
            path,
        );
    }
    let text = complete("auth sufficient pam_wheel.so trust use_uid\nauth required pam_unix.so");
    for (path, severity) in [("/etc/pam.d/su", "medium"), ("/etc/pam.d/sshd", "high")] {
        let condition = format!("{severity} PAM-STACK-CONDITION 0:1");
        expect(
            &check(&[(path, text.as_str()), OTHER], &current()),
            &[condition.as_str(), unlimited!(2)],
            path,
        );
    }
}

#[test]
fn login_screens_let_somebody_in_on_purpose() {
    for (path, lines, expected) in [
        (
            "/etc/pam.d/gdm-launch-environment",
            "auth required pam_permit.so",
            "medium PAM-STACK-OPEN 0:1",
        ),
        (
            "/etc/pam.d/sddm-autologin",
            "auth required pam_succeed_if.so uid >= 1000\nauth required pam_permit.so",
            "medium PAM-STACK-CONDITION 0:1",
        ),
        // The one that asks for a password.
        (
            "/etc/pam.d/gdm-password",
            "auth required pam_permit.so",
            "high PAM-STACK-OPEN 0:1",
        ),
    ] {
        let text = complete(lines);
        expect(
            &check(&[(path, text.as_str()), OTHER], &current()),
            &[expected],
            path,
        );
    }
}

#[test]
fn conditions() {
    for (line, severity) in [
        ("auth sufficient pam_succeed_if.so uid >= 1000", "high"),
        ("auth sufficient pam_rhosts.so", "high"),
        ("auth sufficient pam_localuser.so", "high"),
        (
            "auth sufficient pam_listfile.so item=user sense=allow file=/etc/a onerr=fail",
            "high",
        ),
        ("auth sufficient pam_wheel.so trust use_uid", "medium"),
        ("auth sufficient pam_wheel.so trust deny", "high"),
        ("auth sufficient pam_timestamp.so", "low"),
    ] {
        let condition = format!("{severity} PAM-STACK-CONDITION 0:1");
        expect(
            &auth(&format!("{line}\nauth required pam_unix.so")),
            &[condition.as_str(), unlimited!(2)],
            line,
        );
    }
    // The same modules as an extra condition, and without a yes.
    for line in [
        "auth required pam_succeed_if.so uid >= 1000",
        "auth required pam_wheel.so use_uid",
        "auth sufficient pam_wheel.so",
    ] {
        expect(
            &auth(&format!("{line}\nauth required pam_unix.so")),
            &[unlimited!(2)],
            line,
        );
    }
}

#[test]
fn a_second_factor_that_is_not_set_up() {
    expect(
        &auth("auth required pam_u2f.so nouserok"),
        &[
            "high PAM-STACK-CONDITION 0:1",
            "medium PAM-FACTOR-OPTIONAL 0:1",
        ],
        "alone",
    );
    expect(
        &auth("auth required pam_unix.so\nauth required pam_u2f.so nouserok"),
        &["medium PAM-FACTOR-OPTIONAL 0:2", unlimited!(1)],
        "after a password",
    );
}

#[test]
fn errors_that_lead_past_the_check() {
    for (lines, expected) in [
        (
            "auth [success=1 authinfo_unavail=1 default=ignore] pam_unix.so
auth requisite pam_deny.so
auth required pam_permit.so",
            vec!["high PAM-STACK-ERROR 0:1", unlimited!(1)],
        ),
        // For a user that `pam_sss` does not know, only `preauth` is left.
        (
            "auth required pam_faillock.so preauth deny=5
auth required pam_sss.so ignore_unknown_user",
            vec!["high PAM-STACK-ERROR 0:2"],
        ),
    ] {
        expect(&auth(lines), &expected, lines);
    }
}

#[test]
fn unknown_modules() {
    expect(
        &auth("auth required pam_vendor.so"),
        &["low PAM-MODULE-UNKNOWN 0:1", "medium PAM-STACK-UNKNOWN 0:1"],
        "alone",
    );
    expect(
        &auth("auth required pam_unix.so\nauth required pam_vendor.so"),
        &["low PAM-MODULE-UNKNOWN 0:2", unlimited!(1)],
        "after a check",
    );
}

#[test]
fn stacks_that_refuse() {
    for (lines, expected) in [
        (
            "auth sufficient pam_unix.so",
            vec!["low PAM-STACK-UNDECIDED 0:1", unlimited!(1)],
        ),
        (
            "auth required pam_unix.so\nauth required pam_deny.so",
            vec!["high PAM-STACK-CLOSED 0:2", unlimited!(1)],
        ),
        // On purpose.
        ("auth required pam_deny.so", vec!["info PAM-STACK-CLOSED 0:1"]),
        (
            "auth [default=die] pam_env.so\nauth required pam_unix.so",
            vec![
                "high PAM-STACK-CLOSED 0:2",
                "medium PAM-CHECK-UNREACHED 0:2",
                unlimited!(2),
            ],
        ),
        (
            "auth [success=2 default=bad] pam_unix.so\nauth required pam_env.so",
            vec![
                "high PAM-STACK-CLOSED 0:2",
                "medium PAM-JUMP 0:1",
                unlimited!(1),
            ],
        ),
    ] {
        expect(&auth(lines), &expected, lines);
    }
}

#[test]
fn passwords_of_earlier_modules() {
    expect(
        &auth("auth required pam_unix.so use_first_pass"),
        &["low PAM-FIRST-PASS 0:1", unlimited!(1)],
        "nothing before",
    );
    expect(
        &auth("auth required pam_ldap.so\nauth required pam_unix.so use_first_pass"),
        &[unlimited!(2)],
        "after a module that asks",
    );
}

#[test]
fn accounts() {
    const AUTH: &str = "auth required pam_unix.so";
    const SESSION: &str = "session required pam_unix.so\n";
    for (lines, expected) in [
        ("account required pam_unix.so", vec![unlimited!(1)]),
        (
            "account required pam_permit.so",
            vec!["medium PAM-STACK-OPEN 0:2", unlimited!(1)],
        ),
        // It offers this type, too, and does not look at the dates of the account.
        (
            "account required pam_securetty.so",
            vec!["medium PAM-STACK-OPEN 0:2", unlimited!(1)],
        ),
        (
            "account sufficient pam_localuser.so\naccount required pam_unix.so",
            vec!["low PAM-STACK-CONDITION 0:2", unlimited!(1)],
        ),
        (
            "account required pam_permit.so
account [success=ok user_unknown=ignore default=bad] pam_ldap.so",
            vec!["low PAM-STACK-ERROR 0:3", unlimited!(1)],
        ),
        (
            "account required pam_vendor.so",
            vec![
                "low PAM-MODULE-UNKNOWN 0:2",
                "low PAM-STACK-UNKNOWN 0:2",
                unlimited!(1),
            ],
        ),
        ("", vec!["low PAM-STACK-MISSING 0:1", unlimited!(1)]),
    ] {
        let text = format!("{AUTH}\n{lines}\n{SESSION}");
        expect(&app(&text), &expected, lines);
    }
}

#[test]
fn types_without_lines() {
    expect(
        &app("auth required pam_unix.so\naccount required pam_unix.so\n"),
        &["info PAM-STACK-MISSING 0:1", unlimited!(1)],
        "no session",
    );
    expect(
        &app("account required pam_unix.so\nsession required pam_unix.so\n"),
        &["info PAM-STACK-MISSING 0:1"],
        "no auth",
    );
    // A service that only changes passwords.
    expect(&app("password required pam_deny.so\n"), &[], "password only");
}

#[test]
fn include_and_substack_differ() {
    let inner = ("/etc/pam.d/inner", "auth sufficient pam_unix.so\n");
    // `sufficient` ends the whole stack.
    let text = complete("auth include inner\nauth required pam_deny.so");
    expect(
        &check(&[("/etc/pam.d/app", text.as_str()), OTHER, inner], &current()),
        &["medium PAM-ATTEMPTS-UNLIMITED 2:1"],
        "include",
    );
    // It ends only the substack, and `pam_deny` refuses.
    let text = complete("auth substack inner\nauth required pam_deny.so");
    expect(
        &check(&[("/etc/pam.d/app", text.as_str()), OTHER, inner], &current()),
        &[
            "high PAM-STACK-CLOSED 0:2",
            "medium PAM-ATTEMPTS-UNLIMITED 2:1",
        ],
        "substack",
    );
}
