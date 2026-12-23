//! Which texts count, and includes.

mod common;

use common::{check, complete, current, expect, old, OTHER};
use embedded_sec_pam_config_audit::{Policy, Version};

const APP: &str = "/etc/pam.d/app";
/// Sound, and without a password that could be guessed.
const KEY: &str = "auth required pam_u2f.so";

#[test]
fn includes_that_were_not_given() {
    let text = complete("auth include inner\nauth required pam_deny.so");
    let files = [(APP, text.as_str()), OTHER];
    // The lines can do anything.
    expect(
        &check(&files, &Policy::new().with_version(Version::new(1, 7, 4))),
        &["high PAM-INCLUDE 0:1"],
        "not given",
    );
    // The file does not exist.
    expect(
        &check(&files, &current()),
        &["high PAM-INCLUDE 0:1", "high PAM-STACK-CLOSED 0:1"],
        "missing",
    );
    // It was given, but could not be judged.
    let files = [
        (APP, text.as_str()),
        OTHER,
        ("/etc/pam.d/inner", "a\0u\0t\0h\0"),
    ];
    expect(
        &check(&files, &current()),
        &["high PAM-INCLUDE 0:1", "high PAM-UTF16 2:1"],
        "not judged",
    );
}

#[test]
fn includes_by_path() {
    let text = complete("auth include /etc/a/inner");
    let inner = "auth sufficient pam_permit.so\n";
    expect(
        &check(
            &[(APP, text.as_str()), OTHER, ("/etc/a/inner", inner)],
            &current(),
        ),
        &["high PAM-STACK-OPEN 2:1"],
        "a file outside of the directory",
    );
}

#[test]
fn cycles() {
    let text = complete("auth include inner");
    let inner = "auth required pam_env.so\nauth include app\n";
    expect(
        &check(
            &[(APP, text.as_str()), OTHER, ("/etc/pam.d/inner", inner)],
            &current(),
        ),
        &["high PAM-INCLUDE-CYCLE 2:2", "high PAM-STACK-CLOSED 2:2"],
        "two files",
    );
}

#[test]
fn include_of_debian() {
    let text = format!("@include inner\n{}", complete(KEY));
    expect(
        &check(
            &[
                (APP, text.as_str()),
                OTHER,
                ("/etc/pam.d/inner", "auth sufficient pam_permit.so\n"),
            ],
            &current(),
        ),
        // `sufficient` in the included file ends the stack.
        &[
            "high PAM-STACK-OPEN 2:1",
            "low PAM-INCLUDE-DEBIAN 0:1",
            "low PAM-INCLUDED-OPEN 2:1",
        ],
        "all types",
    );
}

#[test]
fn included_texts_that_are_open_alone() {
    let inner = "auth required pam_permit.so\n";
    // As a part of `app` it is sound, since a check stands before it.
    for (path, expected) in [
        ("/etc/pam.d/inner", vec!["low PAM-INCLUDED-OPEN 2:1"]),
        // No program can ask for a service there.
        ("/etc/a/inner", vec![]),
    ] {
        let text = complete(&format!("{KEY}\nauth include {path}"));
        expect(
            &check(&[(APP, text.as_str()), OTHER, (path, inner)], &current()),
            &expected,
            path,
        );
    }
}

#[test]
fn two_texts_with_one_name() {
    let sound = complete(KEY);
    let open = complete("auth required pam_permit.so");
    expect(
        &check(
            &[(APP, sound.as_str()), OTHER, (APP, open.as_str())],
            &current(),
        ),
        &["medium PAM-FILE-OVERRIDDEN 2:1"],
        "in the same directory",
    );
}

#[test]
fn a_finding_that_services_share() {
    let text = complete("auth include inner");
    let files = [
        (APP, text.as_str()),
        OTHER,
        ("/etc/pam.d/inner", "auth required pam_unix.so\n"),
        ("/etc/pam.d/second", text.as_str()),
    ];
    expect(
        &check(&files, &current()),
        &["medium PAM-ATTEMPTS-UNLIMITED 2:1 x2"],
        "two services",
    );
}

#[test]
fn directories() {
    let sound = complete(KEY);
    let open = complete("auth required pam_permit.so");
    // The second text is always sound.
    for (first, text, second, policy, expected) in [
        // `/etc` counts, so the open one is not used.
        (
            "/usr/lib/pam.d/app",
            &open,
            APP,
            current(),
            vec!["info PAM-FILE-OVERRIDDEN 0:1"],
        ),
        (
            "/usr/lib/pam.d/app",
            &sound,
            "/etc/pam.d/b",
            current(),
            vec![],
        ),
        (
            "/usr/lib/pam.d/app",
            &sound,
            "/etc/pam.d/b",
            old(1, 1, 8),
            vec!["low PAM-FILE-VENDOR 0:1"],
        ),
        (
            "/usr/share/pam.d/app",
            &sound,
            "/etc/pam.d/b",
            current(),
            vec!["low PAM-FILE-VENDOR 0:1"],
        ),
        // Judged although it is in the wrong place.
        (
            "/srv/app",
            &open,
            APP,
            current(),
            vec!["high PAM-STACK-OPEN 0:1", "medium PAM-FILE-PLACE 0:1"],
        ),
        (
            "/etc/pam.d/App",
            &open,
            APP,
            current(),
            vec!["medium PAM-FILE-NAME 0:1"],
        ),
    ] {
        let files = [(first, text.as_str()), (second, sound.as_str()), OTHER];
        expect(&check(&files, &policy), &expected, first);
    }
}

#[test]
fn other() {
    let sound = complete(KEY);
    let files = [(APP, sound.as_str())];
    expect(&check(&files, &current()), &["low PAM-OTHER-MISSING"], "all");
    expect(
        &check(&files, &Policy::new().with_version(Version::new(1, 7, 4))),
        &["medium PAM-OTHER-MISSING"],
        "perhaps not given",
    );
    expect(
        &check(
            &[
                (APP, sound.as_str()),
                ("/etc/pam.d/other", "auth required pam_permit.so\n"),
            ],
            &current(),
        ),
        &["high PAM-STACK-OPEN 1:1"],
        "open",
    );
}

#[test]
fn one_file_for_all_services() {
    let conf = "\
# service type control module
Login auth required pam_u2f.so
login account required pam_unix.so
login session required pam_unix.so
ftp auth sufficient pam_permit.so
ftp account required pam_unix.so
ftp session required pam_unix.so
OTHER auth required pam_deny.so
OTHER account required pam_deny.so
";
    expect(
        &check(&[("/etc/pam.conf", conf)], &current()),
        &["high PAM-STACK-OPEN 0:5"],
        "alone",
    );
    let sound = complete(KEY);
    expect(
        &check(
            &[("/etc/pam.conf", conf), (APP, sound.as_str()), OTHER],
            &current(),
        ),
        &["medium PAM-CONF-IGNORED 0:1"],
        "next to a directory",
    );
    // A text in another place is no directory `pam.d`, so `pam.conf` is still read.
    let conf = "\
login auth include /etc/a/inner
login account required pam_unix.so
login session required pam_unix.so
other auth required pam_deny.so
other account required pam_deny.so
";
    expect(
        &check(
            &[
                ("/etc/pam.conf", conf),
                ("/etc/a/inner", "auth sufficient pam_permit.so\n"),
            ],
            &current(),
        ),
        &["high PAM-STACK-OPEN 1:1"],
        "with an included text",
    );
}
