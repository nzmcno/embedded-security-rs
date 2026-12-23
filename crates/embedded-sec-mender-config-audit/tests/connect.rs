//! `mender-connect.conf`: terminal, sessions, file transfer, port forwarding.

mod common;

use common::{connect, connect_and, connect_with, CONNECT, NEWEST_CONNECT};
use embedded_sec_mender_config_audit::Version;

const fn version(major: u8, minor: u8, patch: u8) -> Option<Version> {
    Some(Version::new(major, minor, patch))
}

#[test]
fn the_quiet_text() {
    assert_eq!(connect(CONNECT, NEWEST_CONNECT), "info TERMINAL-ON");
    assert_eq!(
        connect_with(&[], None),
        "medium SETTING-VERSION 3, medium SETTING-VERSION 4, \
         medium SESSION-NO-LIMIT, medium CHROOT-CHECK-OLD 5"
    );
}

#[test]
fn defaults() {
    let user = "{\"User\": \"support\"}";
    assert_eq!(
        connect(user, NEWEST_CONNECT),
        "info TERMINAL-ON, high FILES-NO-LIMITS, medium PORT-FORWARD-ON"
    );
    assert_eq!(
        connect(user, version(2, 3, 4)),
        "info TERMINAL-ON, medium SESSION-NO-LIMIT, high FILES-NO-LIMITS, medium PORT-FORWARD-ON"
    );
    // Version 1.0 has only the terminal.
    assert_eq!(
        connect(user, version(1, 0, 0)),
        "info TERMINAL-ON, medium SESSION-NO-LIMIT"
    );
    assert_eq!(
        connect("{}", NEWEST_CONNECT),
        "medium USER-MISSING, info TERMINAL-ON, high FILES-NO-LIMITS, medium PORT-FORWARD-ON"
    );
}

#[test]
fn terminal_as_root() {
    let root = (2, r#""User": "root","#);
    assert_eq!(connect_with(&[root], NEWEST_CONNECT), "high TERMINAL-ROOT 2");
    let off = (6, r#", "Terminal": {"Disable": true}"#);
    assert_eq!(connect_with(&[root, off], NEWEST_CONNECT), "");
    // This version cannot turn anything off.
    assert_eq!(
        connect_with(&[root, off], version(1, 0, 0)),
        "medium SETTING-IGNORED 3, medium SETTING-IGNORED 4, medium SETTING-IGNORED 6, \
         high TERMINAL-ROOT 2, medium SESSION-NO-LIMIT"
    );
}

#[test]
fn user_and_shell() {
    assert_eq!(
        connect_with(&[(2, r#""User": "","#)], NEWEST_CONNECT),
        "medium USER-MISSING 2"
    );
    assert_eq!(
        connect_and(r#""ShellCommand": "/tmp/sh""#, NEWEST_CONNECT),
        "high PATH-TEMPORARY 6"
    );
    assert_eq!(connect_and(r#""ShellCommand": "/bin/sh""#, NEWEST_CONNECT), "");
}

#[test]
fn sessions() {
    for (settings, expected) in [
        (r#""StopExpired": false, "ExpireAfter": 60"#, "medium SESSION-NO-LIMIT 6"),
        (r#""StopExpired": true"#, ""),
        (r#""ExpireAfter": 60, "ExpireAfterIdle": 60"#, "low SESSION-IDLE-ONLY 6"),
        (r#""ExpireAfterIdle": 3600"#, ""),
        (r#""ExpireAfterIdle": 3601"#, "low SESSION-LONG 6"),
        (r#""ExpireAfter": 86400"#, ""),
        (r#""ExpireAfter": 86401"#, "low SESSION-LONG 6"),
        (r#""ExpireAfter": -1"#, "high VALUE-TYPE 6"),
    ] {
        let sessions = format!("\"Sessions\": {{{settings}}}");
        assert_eq!(connect_and(&sessions, NEWEST_CONNECT), expected, "{settings}");
    }
}

/// Before 3.0.0 there is no limit unless one is given.
#[test]
fn sessions_of_older_versions() {
    let old = version(2, 3, 4);
    for (settings, expected) in [
        (r#""StopExpired": true"#, "medium SESSION-NO-LIMIT 6, "),
        (
            r#""StopExpired": true, "ExpireAfter": 0, "ExpireAfterIdle": 0"#,
            "medium SESSION-NO-LIMIT 6, ",
        ),
        (r#""StopExpired": true, "ExpireAfter": 3600"#, ""),
        (r#""StopExpired": true, "ExpireAfterIdle": 600"#, ""),
        // Without `StopExpired`, the program ignores the limits.
        (r#""ExpireAfterIdle": 600"#, "medium SESSION-NO-LIMIT, "),
    ] {
        let sessions = format!("\"Sessions\": {{{settings}}}");
        let expected = format!("{expected}medium CHROOT-CHECK-OLD 5");
        assert_eq!(connect_and(&sessions, old), expected, "{settings}");
    }
}

#[test]
fn limits_that_are_off() {
    let off = (4, r#""Limits": { "Enabled": false, "FileTransfer": {"#);
    assert_eq!(connect_with(&[off], NEWEST_CONNECT), "high FILES-NO-LIMITS 4");
    let disabled = (6, r#", "FileTransfer": {"Disable": true}"#);
    assert_eq!(connect_with(&[off, disabled], NEWEST_CONNECT), "");
    // Version 1.1 has file transfer, but no limits for it.
    assert_eq!(
        connect_with(&[], version(1, 1, 1)),
        "medium SETTING-IGNORED 4, medium SESSION-NO-LIMIT, high FILES-NO-LIMITS"
    );
}

#[test]
fn directory_of_file_transfer() {
    for (chroot, expected) in [
        (r#""Chroot": "/","#, "high FILES-ROOT-OPEN 5"),
        (r#""Chroot": "","#, "high FILES-ROOT-OPEN 5"),
        // The line that turns the limits on.
        ("", "high FILES-ROOT-OPEN 4"),
        (r#""Chroot": "/etc","#, "medium FILES-SYSTEM-PLACE 5"),
        (r#""Chroot": "/tmp/exchange","#, "low PATH-TEMPORARY 5"),
        (r#""Chroot": "exchange","#, "medium PATH-UNCLEAR 5"),
    ] {
        let line = format!("{chroot} \"MaxFileSize\": 1000000 }} }}");
        assert_eq!(connect_with(&[(5, &line)], NEWEST_CONNECT), expected, "{chroot}");
    }
    assert_eq!(connect_with(&[], version(3, 1, 0)), "medium CHROOT-CHECK-OLD 5");
}

#[test]
fn other_limits() {
    let line = r#""Chroot": "/data/exchange", "MaxFileSize": 0, "AllowOverwrite": true,
        "FollowSymLinks": true, "AllowSuid": true, "PreserveMode": false } }"#;
    assert_eq!(
        connect_with(&[(5, line)], NEWEST_CONNECT),
        "low FILES-OVERWRITE 5, low FILES-LINKS 6, medium FILES-SUID 6, \
         low SETTING-NO-EFFECT 6, low FILES-NO-SIZE-LIMIT 5"
    );
    // In the documentation, but unknown to the program.
    let line = r#""Chroot": "/data/exchange", "MaxFileSize": 1, "PreserveGroup": true } }"#;
    assert_eq!(
        connect_with(&[(5, line)], NEWEST_CONNECT),
        "medium KEY-UNKNOWN 5"
    );
    let line = r#""Chroot": "/data/exchange" } }"#;
    assert_eq!(
        connect_with(&[(5, line)], NEWEST_CONNECT),
        "low FILES-NO-SIZE-LIMIT 4"
    );
}

#[test]
fn port_forwarding() {
    let on = (3, r#""PortForward": { "Disable": false },"#);
    assert_eq!(connect_with(&[on], NEWEST_CONNECT), "medium PORT-FORWARD-ON 3");
}
