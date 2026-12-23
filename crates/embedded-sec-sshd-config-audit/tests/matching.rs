//! `Match` blocks.

mod common;

use common::{after, audit_file, found_in, version, with, QUIET};
use embedded_sec_sshd_config_audit::{FindingKind, Keyword, Scope};

#[test]
fn blocks_that_weaken_the_global_values() {
    for (block, expected) in [
        ("PasswordAuthentication yes", "medium PASSWORD 9*"),
        ("KbdInteractiveAuthentication yes", "medium KBDINT-PASSWORD 9*"),
        ("PermitRootLogin yes", "medium ROOT-LOGIN 9*"),
        (
            "PermitRootLogin yes\nPasswordAuthentication yes",
            "medium PASSWORD 10*, high ROOT-PASSWORD 9*",
        ),
        ("PermitRootLogin forced-commands-only", "low MATCH-LOOSENS 9*"),
        ("DisableForwarding no", "low MATCH-LOOSENS 9*"),
        ("MaxAuthTries 8", "low MANY-TRIES 9*"),
        // The list replaces the global one.
        ("AllowGroups guests", "low MATCH-LOOSENS 9*"),
        ("HostbasedAuthentication yes", "medium HOSTBASED 9*"),
        // Not weaker.
        ("PasswordAuthentication no", ""),
        ("MaxAuthTries 3", ""),
        ("ForceCommand internal-sftp", ""),
        // Often intended.
        ("DenyUsers *", "low NO-LOGIN 9*"),
        ("PubkeyAuthentication no", "low PUBKEY-OFF 9*, low NO-LOGIN 8*"),
    ] {
        assert_eq!(after(&format!("Match User guest\n{block}")), expected, "{block}");
    }
}

#[test]
fn a_block_can_change_what_a_global_line_means() {
    let global = with("AuthenticationMethods publickey,password\nPasswordAuthentication yes");
    // Eight lines before it.
    let text = format!("{global}Match Address 192.0.2.0/24\nAuthenticationMethods any\n");
    assert_eq!(
        found_in(&text),
        "medium PASSWORD 9*, low MATCH-LOOSENS 10*, info PASSWORD-SECOND 1"
    );
    let findings = audit_file(&text, version(10, 6));
    let password = findings.iter().next().unwrap();
    assert_eq!((password.scope, password.related), (Scope::SomeConnections, Some(2)));
    assert!(findings.contains(FindingKind::MatchLoosens(Keyword::AuthenticationMethods)));
}

#[test]
fn a_block_ends_at_the_next_one() {
    // The first value within a block counts.
    let blocks = "Match User a\nMaxAuthTries 3\nMaxAuthTries 5\n\
                  Match User b\nMaxAuthTries 5\nPasswordAuthentication yes";
    assert_eq!(after(blocks), "low VALUE-IGNORED 10*, medium PASSWORD 13*");
}

#[test]
fn what_the_global_values_allow_is_not_repeated() {
    let text = format!(
        "{}Match User guest\nPasswordAuthentication yes\nX11Forwarding no\n",
        with("PasswordAuthentication yes")
    );
    assert_eq!(found_in(&text), "medium PASSWORD 1");
}

#[test]
fn match_all() {
    for (lines, expected) in [
        (
            "Match all\nPasswordAuthentication yes",
            "low MATCH-ALL-OVERRIDES 9, medium PASSWORD 9",
        ),
        ("Match all\nPasswordAuthentication no", ""),
        // A keyword that sshd reads once.
        ("Match all\nUsePAM no", "medium VALUE-IGNORED 9"),
        ("Match all\nStrictModes no", "medium STRICT-MODES-OFF 9"),
        // It also ends a block.
        ("Match User guest\nMatch all\nMaxAuthTries 7", "low MANY-TRIES 10"),
    ] {
        assert_eq!(after(lines), expected, "{lines}");
    }
    // The first block that sets a keyword wins, also over a later condition.
    for (lines, expected) in [
        (
            "Match all\nMaxAuthTries 3\nMatch User guest\nMaxAuthTries 8",
            "low VALUE-IGNORED 11*",
        ),
        (
            "Match all\nPermitRootLogin yes\nMatch User guest\nPermitRootLogin no",
            "low MATCH-ALL-OVERRIDES 9, medium VALUE-IGNORED 11*, medium ROOT-LOGIN 9",
        ),
        ("Match User guest\nMaxAuthTries 8\nMatch all\nMaxAuthTries 3", "low MANY-TRIES 9*"),
    ] {
        assert_eq!(after(lines), expected, "{lines}");
    }
    // The global value does not count, so it has no finding.
    let text = format!("{}Match all\nLogLevel INFO\n", with("LogLevel QUIET"));
    assert_eq!(found_in(&text), "low MATCH-ALL-OVERRIDES 10");
}

#[test]
fn mistakes() {
    for (lines, expected) in [
        ("Match", "high MATCH-INVALID 8"),
        ("Match Users guest", "high MATCH-INVALID 8"),
        ("Match User", "high MATCH-INVALID 8"),
        ("Match all User guest", "high MATCH-INVALID 8"),
        // The block is evaluated nevertheless.
        (
            "Match Usr guest\nPasswordAuthentication yes",
            "high MATCH-INVALID 8, medium PASSWORD 9*",
        ),
        ("Match User guest\nUsePAM no", "high NOT-IN-MATCH 9*"),
        ("Match User guest\nBanner", "high ARGUMENT-MISSING 9*"),
        // Allowed if the version fits.
        ("Match version OpenSSH_9.*\nUsePAM no", "medium NOT-IN-MATCH 9*"),
    ] {
        assert_eq!(after(lines), expected, "{lines}");
    }
    assert_eq!(QUIET.lines().count(), 7);
}
