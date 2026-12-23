//! Modules and their arguments.

mod common;

use common::{auth, check, complete, current, expect, old, OTHER};
use embedded_sec_pam_config_audit::Policy;

/// Judges a line for `password` or `session` after sound lines of the other types. It is
/// line 4.
fn line_4(line: &str, policy: &Policy) -> Vec<String> {
    // A key instead of a password, so that no limit of attempts is needed.
    let text = format!("{}{line}\n", complete("auth required pam_u2f.so"));
    check(&[("/etc/pam.d/app", text.as_str()), OTHER], policy)
}

#[test]
fn empty_passwords() {
    for option in ["nullok", "nullok_secure"] {
        expect(
            &auth(&format!("auth required pam_unix.so {option}")),
            &[
                "medium PAM-ATTEMPTS-UNLIMITED 0:1",
                "medium PAM-EMPTY-PASSWORD 0:1",
            ],
            option,
        );
    }
    expect(
        &auth("auth required pam_ldap.so nullok"),
        &[
            "info PAM-ATTEMPTS-UNLIMITED 0:1",
            "medium PAM-EMPTY-PASSWORD 0:1",
        ],
        "pam_ldap",
    );
}

#[test]
fn hash_schemes() {
    for (options, expected) in [
        ("yescrypt", vec![]),
        ("bigcrypt", vec!["high PAM-HASH-WEAK 0:4"]),
        ("md5", vec!["medium PAM-HASH-WEAK 0:4"]),
        // The last scheme counts.
        ("md5 yescrypt", vec![]),
        ("sha512", vec!["low PAM-HASH-ROUNDS 0:4"]),
        ("sha512 rounds=4999", vec!["medium PAM-HASH-ROUNDS 0:4"]),
        ("sha512 rounds=5000", vec!["low PAM-HASH-ROUNDS 0:4"]),
        ("sha256 rounds=99999", vec!["low PAM-HASH-ROUNDS 0:4"]),
        ("sha256 rounds=100000", vec![]),
        // Dropped, so it is 5000.
        ("sha512 rounds=999", vec!["low PAM-HASH-ROUNDS 0:4"]),
        ("blowfish", vec!["medium PAM-HASH-ROUNDS 0:4"]),
        ("blowfish rounds=9", vec!["medium PAM-HASH-ROUNDS 0:4"]),
        ("blowfish rounds=10", vec![]),
        ("yescrypt rounds=4", vec!["low PAM-HASH-ROUNDS 0:4"]),
        ("shadow", vec!["low PAM-HASH-UNSET 0:4"]),
        ("yescrypt remember=5", vec!["low PAM-HASH-REMEMBER 0:4"]),
        ("yescrypt remember=0", vec![]),
    ] {
        let line = format!("password required pam_unix.so {options}");
        expect(&line_4(&line, &current()), &expected, options);
    }
}

#[test]
fn hash_schemes_of_old_versions() {
    for (options, policy, expected) in [
        ("shadow", old(1, 7, 2), vec!["medium PAM-HASH-UNSET 0:4"]),
        ("shadow", old(1, 7, 3), vec!["low PAM-HASH-UNSET 0:4"]),
        ("yescrypt", old(1, 3, 1), vec!["medium PAM-OPTION-VERSION 0:4"]),
        ("yescrypt", old(1, 4, 0), vec![]),
        (
            "bcrypt rounds=12",
            old(1, 7, 3),
            vec!["medium PAM-OPTION-VERSION 0:4"],
        ),
        ("bcrypt rounds=12", old(1, 7, 4), vec![]),
        ("blowfish rounds=12", old(1, 3, 1), vec![]),
    ] {
        let line = format!("password required pam_unix.so {options}");
        expect(&line_4(&line, &policy), &expected, options);
    }
}

#[test]
fn programs() {
    for (arguments, expected) in [
        ("/usr/bin/a", vec!["info PAM-PROGRAM 0:4"]),
        ("quiet log=/var/log/a /usr/bin/a", vec!["info PAM-PROGRAM 0:4"]),
        ("", vec!["info PAM-PROGRAM 0:4", "medium PAM-PROGRAM-PATH 0:4"]),
        ("a", vec!["info PAM-PROGRAM 0:4", "medium PAM-PROGRAM-PATH 0:4"]),
        (
            "Seteuid /tmp/a",
            vec!["info PAM-PROGRAM 0:4", "high PAM-PROGRAM-WRITABLE 0:4"],
        ),
        // A shell that runs a program.
        (
            "/bin/sh /home/../tmp/a",
            vec!["info PAM-PROGRAM 0:4", "high PAM-PROGRAM-WRITABLE 0:4"],
        ),
        // There is no password in a session.
        ("expose_authtok /usr/bin/a", vec!["info PAM-PROGRAM 0:4"]),
    ] {
        let line = format!("session optional pam_exec.so {arguments}");
        expect(&line_4(&line, &current()), &expected, arguments);
    }
    expect(
        &line_4(
            "password optional pam_exec.so expose_authtok /usr/bin/a",
            &current(),
        ),
        &["info PAM-PROGRAM 0:4", "medium PAM-PROGRAM-PASSWORD 0:4"],
        "password",
    );
    expect(
        &line_4("session optional pam_script.so dir=/tmp/a", &current()),
        &["info PAM-PROGRAM 0:4", "high PAM-PROGRAM-WRITABLE 0:4"],
        "pam_script",
    );
}

#[test]
fn environment_of_the_user() {
    const ON: &str = "medium PAM-ENV-USER 0:4";
    for (options, policy, expected) in [
        ("", current(), vec![]),
        ("user_readenv=1", current(), vec![ON]),
        ("user_readenv=-1", current(), vec![ON]),
        ("user_readenv=0", old(1, 3, 1), vec![]),
        ("", old(1, 3, 1), vec![ON]),
        ("", old(1, 4, 0), vec![]),
    ] {
        let line = format!("session required pam_env.so {options}");
        expect(&line_4(&line, &policy), &expected, options);
    }
}

#[test]
fn logs_and_secrets() {
    for (line, expected) in [
        ("session required pam_unix.so debug", "low PAM-LOG-DEBUG 0:4"),
        (
            "session required pam_tty_audit.so enable=* log_passwd",
            "medium PAM-LOG-SECRETS 0:4",
        ),
        (
            "session optional pam_ldap.so bindpw=synthetic",
            "medium PAM-SECRET 0:4",
        ),
        (
            "session optional pam_mysql.so user=a passwd=synthetic",
            "medium PAM-SECRET 0:4",
        ),
    ] {
        expect(&line_4(line, &current()), &[expected], line);
    }
    expect(
        &auth("auth required pam_userdb.so db=/etc/a debug"),
        &[
            "medium PAM-ATTEMPTS-UNLIMITED 0:1",
            "medium PAM-LOG-SECRETS 0:1",
        ],
        "pam_userdb",
    );
    // A debug option of a module that sees no password.
    expect(
        &line_4("session optional pam_umask.so debug", &current()),
        &[],
        "pam_umask",
    );
}

#[test]
fn lists_and_dates() {
    // An extra condition, so the stack itself is sound.
    for (options, expected) in [
        ("sense=allow onerr=fail", vec![]),
        ("sense=allow onerr=succeed", vec!["medium PAM-LIST-ERROR 0:1"]),
        ("sense=allow errok", vec!["medium PAM-LIST-ERROR 0:1"]),
        ("sense=deny onerr=succeed", vec!["low PAM-LIST-ERROR 0:1"]),
    ] {
        let lines = format!(
            "auth required pam_listfile.so item=user file=/etc/a {options}
auth required pam_u2f.so"
        );
        expect(&auth(&lines), &expected, options);
    }
    for option in ["broken_shadow", "no_pass_expiry"] {
        let text = format!(
            "auth required pam_u2f.so
account required pam_unix.so {option}
session required pam_unix.so
"
        );
        expect(
            &common::app(&text),
            &["low PAM-EXPIRY-IGNORED 0:2"],
            option,
        );
    }
}

#[test]
fn versions_of_modules() {
    for (line, policy, expected) in [
        (
            "password requisite pam_cracklib.so",
            old(1, 5, 0),
            vec!["medium PAM-MODULE-REMOVED 0:4"],
        ),
        ("password requisite pam_cracklib.so", old(1, 4, 0), vec![]),
        (
            "session optional pam_setquota.so",
            old(1, 3, 1),
            vec!["low PAM-MODULE-VERSION 0:4"],
        ),
        ("session optional pam_setquota.so", old(1, 4, 0), vec![]),
        (
            "password required pam_nologin.so",
            current(),
            vec!["medium PAM-MODULE-STACK 0:4"],
        ),
    ] {
        expect(&line_4(line, &policy), &expected, line);
    }
}

#[test]
fn names_and_places_of_modules() {
    for (module, expected) in [
        ("/usr/lib/security/pam_umask.so", vec![]),
        ("$ISA/pam_umask.so", vec![]),
        ("/opt/a/pam_umask.so", vec!["medium PAM-MODULE-PATH 0:4"]),
        ("/tmp/pam_umask.so", vec!["high PAM-MODULE-WRITABLE 0:4"]),
        ("pam_umask", vec!["medium PAM-MODULE-NAME 0:4"]),
        ("pam_vendor.so", vec!["low PAM-MODULE-UNKNOWN 0:4"]),
    ] {
        let line = format!("session optional {module}");
        expect(&line_4(&line, &current()), &expected, module);
    }
}

#[test]
fn unknown_version_is_judged_like_the_worst() {
    let policy = Policy::new().with_all_files();
    for (line, expected) in [
        ("password required pam_unix.so shadow", "medium PAM-HASH-UNSET 0:4"),
        (
            "password required pam_unix.so yescrypt",
            "medium PAM-OPTION-VERSION 0:4",
        ),
        ("session required pam_env.so", "medium PAM-ENV-USER 0:4"),
        (
            "password requisite pam_cracklib.so",
            "medium PAM-MODULE-REMOVED 0:4",
        ),
        (
            "session optional pam_setquota.so",
            "low PAM-MODULE-VERSION 0:4",
        ),
    ] {
        expect(&line_4(line, &policy), &[expected], line);
    }
}
