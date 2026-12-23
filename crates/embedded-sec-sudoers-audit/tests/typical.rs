//! Whole files.

mod common;

use common::{check_doas_with, list, POLICY};
use embedded_sec_sudoers_audit::{
    audit_doas, audit_sudoers, File, FindingKind, Policy, Program, Severity,
};

const EXAMPLE: &str = include_str!("../examples/sudoers");

#[test]
fn example() {
    let files = [("/etc/sudoers", EXAMPLE)];
    let policy = POLICY.with_administrators(&["%wheel"]);
    assert_eq!(list(&files, &policy), ["info SDO-ALL-PASSWORD 0:10"]);
    // Without knowing who administrates the device.
    assert_eq!(list(&files, &POLICY), ["medium SDO-ALL-PASSWORD 0:10"]);
    // sudo-rs reads the same.
    assert_eq!(
        list(&files, &Policy::new(Program::SudoRs)),
        ["medium SDO-ALL-PASSWORD 0:10"]
    );
}

#[test]
fn common_mistakes() {
    let text = "\
Defaults env_keep += \"LD_LIBRARY_PATH\"
Defaults:deploy !authenticate
Cmnd_Alias SHELLS = /bin/sh, /bin/bash
deploy ALL = (ALL) /usr/bin/systemctl *, /usr/bin/journalctl -u web
%staff ALL = (ALL) ALL, !SHELLS
@includedir /etc/sudoers.d
";
    let files = [
        ("/etc/sudoers", text),
        ("/etc/sudoers.d/90.local", "deploy ALL = ALL\n"),
    ];
    assert_eq!(
        list(&files, &POLICY),
        [
            "low SDO-INCLUDE-DIR 0:6",
            "medium SDO-FILE-SKIPPED 1:1",
            "medium SDO-PATH-MISSING -",
            "medium SDO-ENV-KEEP 0:1 LD_LIBRARY_PATH",
            "high SDO-AUTH-OFF 0:2 authenticate",
            "medium SDO-COMMAND-FULL 0:4 systemctl",
            "medium SDO-COMMAND-FULL 0:4 journalctl",
            "medium SDO-ALL-PASSWORD 0:5",
            "medium SDO-REFUSAL 0:5",
        ]
    );
}

#[test]
fn doas_of_a_small_device() {
    check_doas_with(
        &POLICY.with_administrators(&["%wheel"]),
        "# Administrators\npermit persist :wheel\npermit nopass bob as root cmd /sbin/reboot args\n",
        &["info SDO-ALL-PASSWORD 0:2"],
    );
}

#[test]
fn results_beyond_the_room() {
    let files = [File::new("/etc/sudoers", b"bob ALL=NOPASSWD: ALL")];
    let findings = audit_sudoers::<0>(&files, &POLICY);
    assert_eq!((findings.len(), findings.dropped()), (0, 2));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
    assert_eq!(findings.contains(FindingKind::AllNoPassword), None);
    assert!(audit_doas::<1>(b"permit nopass root\n", &POLICY).is_empty());
}
