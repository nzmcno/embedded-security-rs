//! Logins, root, sources of keys, lists of users.

mod common;

use common::{audit_file, before, found, found_in, version, with, QUIET};
use embedded_sec_sshd_config_audit::{audit, FindingKind, Findings, Input, OpenSshVersion};

fn check(cases: &[(&str, &str)]) {
    for (lines, expected) in cases {
        assert_eq!(before(lines), *expected, "{lines}");
    }
}

#[test]
fn passwords() {
    check(&[
        ("PasswordAuthentication yes", "medium PASSWORD 1"),
        ("KbdInteractiveAuthentication yes", "medium KBDINT-PASSWORD 1"),
        // An old name of the same keyword, and the first line counts.
        ("ChallengeResponseAuthentication yes", "medium KBDINT-PASSWORD 1"),
        ("KbdInteractiveAuthentication yes\nUsePAM no", ""),
        (
            "AuthenticationMethods publickey,password\nPasswordAuthentication yes",
            "info PASSWORD-SECOND 1",
        ),
        (
            "AuthenticationMethods publickey password\nPasswordAuthentication yes",
            "medium PASSWORD 2",
        ),
        (
            "AuthenticationMethods publickey,password password,keyboard-interactive\n\
             PasswordAuthentication yes\nKbdInteractiveAuthentication yes",
            "medium PASSWORD 2",
        ),
        // Passwords are on, but no list has them.
        ("AuthenticationMethods publickey\nPasswordAuthentication yes", ""),
    ]);
}

#[test]
fn keyboard_interactive_by_version() {
    let text = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\n";
    let kinds = [FindingKind::KbdInteractivePassword, FindingKind::KbdInteractiveOldName];
    let contains = |text: &str, version: Option<OpenSshVersion>| {
        let findings = audit_file(text, version);
        kinds.map(|kind| findings.contains(kind))
    };
    assert_eq!(contains(text, version(8, 7)), [false, false]);
    assert_eq!(contains(text, version(8, 6)), [true, true]);
    assert_eq!(contains(text, None), [false, true]);
    let both = format!("{text}ChallengeResponseAuthentication no\n");
    for version in [version(8, 7), version(8, 6), None] {
        assert_eq!(contains(&both, version), [false, false]);
    }
    // Up to 8.6 the other name decides.
    let mixed = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\n\
                 ChallengeResponseAuthentication no\nUsePAM yes\n";
    assert_eq!(contains(mixed, version(8, 6)), [false, false]);
    assert_eq!(contains(mixed, version(8, 7)), [true, false]);
    // Without PAM it does not matter.
    assert_eq!(contains(&text.replace("yes", "no"), None), [false, false]);
}

#[test]
fn unknown_values() {
    let text = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\n";
    assert!(audit_file(text, None).contains(FindingKind::KbdInteractiveUnclear));
    // The default of `UsePAM` is known.
    assert!(!audit_file(text, version(9, 9)).contains(FindingKind::KbdInteractiveUnclear));
}

#[test]
fn root() {
    check(&[
        ("PermitRootLogin yes", "medium ROOT-LOGIN 1"),
        ("PermitRootLogin prohibit-password", ""),
        ("PermitRootLogin forced-commands-only", ""),
        (
            "PermitRootLogin yes\nPasswordAuthentication yes",
            "medium PASSWORD 2, high ROOT-PASSWORD 1",
        ),
        (
            "PermitRootLogin yes\nKbdInteractiveAuthentication yes",
            "medium KBDINT-PASSWORD 2, high ROOT-PASSWORD 1",
        ),
        ("PermitRootLogin prohibit-password\nPasswordAuthentication yes", "medium PASSWORD 2"),
    ]);
}

#[test]
fn root_before_7_1() {
    let text = "PermitRootLogin without-password\nPasswordAuthentication no\nUsePAM yes\n";
    let kinds = [FindingKind::RootPassword, FindingKind::RootOldVersion];
    for (version, expected) in [
        (version(6, 9), [true, false]),
        (version(7, 0), [true, false]),
        (version(7, 1), [false, false]),
        (None, [false, true]),
    ] {
        let findings = audit_file(text, version);
        assert_eq!(kinds.map(|kind| findings.contains(kind)), expected, "{version:?}");
    }
    // The default was `yes`, and in 7.0 the new one had no effect.
    assert!(audit_file("", version(6, 9)).contains(FindingKind::RootPassword));
    assert!(audit_file("", version(7, 0)).contains(FindingKind::RootPassword));
    assert!(!audit_file("", version(7, 1)).contains(FindingKind::RootPassword));

    let is_reported = |text: &str, version: Option<OpenSshVersion>| {
        audit_file(text, version).contains(FindingKind::RootPassword)
    };
    let text = "PermitRootLogin without-password\nPasswordAuthentication yes\nUsePAM no\n";
    assert!(is_reported(text, version(7, 0)));
    // Up to 6.9 only the method `password` was banned, not `none`.
    assert!(!is_reported(text, version(6, 9)));
    assert!(is_reported(&format!("{text}PermitEmptyPasswords yes\n"), version(6, 9)));
    let text = format!("{text}AuthenticationMethods publickey\n");
    assert!(!is_reported(&text, version(7, 0)));

    // `sshd -T` prints the old name in every version. This one is 7.4 or later.
    let text = with("PermitRootLogin without-password\nKbdInteractiveAuthentication yes");
    let findings: Findings<16> = audit(text.as_bytes(), Input::Effective, None);
    assert!(findings.contains(FindingKind::KbdInteractivePassword));
    assert!(!findings.contains(FindingKind::RootOldVersion));
}

#[test]
fn other_logins() {
    check(&[
        ("PermitEmptyPasswords yes", "low EMPTY-PASSWORDS 1"),
        (
            "PermitEmptyPasswords yes\nPasswordAuthentication yes",
            "medium PASSWORD 2, high EMPTY-PASSWORDS 1",
        ),
        ("HostbasedAuthentication yes", "medium HOSTBASED 1"),
        (
            "HostbasedAuthentication yes\nAuthenticationMethods publickey,hostbased",
            "low HOSTBASED 1",
        ),
        ("IgnoreRhosts no", "info RHOSTS 1"),
        ("IgnoreRhosts no\nHostbasedAuthentication yes", "medium HOSTBASED 2, medium RHOSTS 1"),
        (
            "IgnoreRhosts shosts-only\nHostbasedAuthentication yes",
            "medium HOSTBASED 2, low RHOSTS 1",
        ),
        ("GSSAPIAuthentication yes", "info OTHER-SOURCE 1"),
        ("AuthorizedKeysCommand /usr/bin/keys %u", "info OTHER-SOURCE 1"),
        ("TrustedUserCAKeys /etc/ssh/ca.pub", "info OTHER-SOURCE 1"),
        ("TrustedUserCAKeys none", ""),
    ]);
}

#[test]
fn nobody_can_log_in() {
    check(&[
        ("PubkeyAuthentication no", "low PUBKEY-OFF 1, high NO-LOGIN 0"),
        (
            "PubkeyAuthentication no\nGSSAPIAuthentication yes",
            "low PUBKEY-OFF 1, info OTHER-SOURCE 2",
        ),
        ("AuthenticationMethods password", "high NO-LOGIN 1"),
        ("MaxAuthTries 0", "high NO-LOGIN 1"),
        ("DenyUsers *", "high NO-LOGIN 1"),
        ("DenyGroups *", "high NO-LOGIN 1"),
        ("DenyUsers *@198.51.100.7", ""),
    ]);
}

#[test]
fn lists_of_users() {
    check(&[
        ("AllowUsers alice bob@192.0.2.0/24", ""),
        ("AllowUsers *", "low LOGIN-LIST-OPEN 1"),
        ("AllowUsers alice *@192.0.2.0/24", "low LOGIN-LIST-OPEN 1"),
        ("AllowUsers alice,bob", "medium PATTERN-COMMA 1"),
        ("AllowUsers !root", "medium PATTERN-NEGATED 1"),
        ("DenyGroups guests !admins", "medium PATTERN-NEGATED 1"),
        // Each line counts.
        ("AllowUsers alice\nAllowUsers *", "low LOGIN-LIST-OPEN 2"),
    ]);
    assert_eq!(found_in(&QUIET.replace("AllowGroups admins", "")), "info NO-LOGIN-LIST 0");
}

#[test]
fn files() {
    check(&[
        ("StrictModes no", "medium STRICT-MODES-OFF 1"),
        ("PermitUserEnvironment yes", "medium USER-ENVIRONMENT 1"),
        ("PermitUserEnvironment LANG,LD_*", "medium USER-ENVIRONMENT 1"),
        ("PermitUserEnvironment LANG", "low USER-ENVIRONMENT 1"),
        ("PermitUserEnvironment no", ""),
        ("AuthorizedKeysFile none", "low KEYS-FILE-NONE 1"),
        ("AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys", "low KEYS-FILE-SHARED 1"),
        ("AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u", ""),
    ]);
}

#[test]
fn count_and_related_line() {
    let findings = audit_file("PermitRootLogin yes\nPermitRootLogin no\n", version(9, 9));
    let ignored = findings.iter().next().unwrap();
    assert_eq!(
        ignored.to_string(),
        "[medium] SSHD-VALUE-IGNORED: line 2: PermitRootLogin: ignored, an earlier line has \
         another value (see line 1)"
    );
    assert!(found(&findings).contains("high ROOT-PASSWORD 1"));
}
