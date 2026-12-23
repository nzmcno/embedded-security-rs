//! Rules of the ACL file.

mod common;

use common::{found, BASE};
use embedded_sec_mosquitto_config_audit::Version;

/// The findings about the ACL file. Clients without a name get in if
/// `is_anonymous` is set.
fn rules(acl: &str, is_anonymous: bool, version: Version) -> Vec<String> {
    let config = BASE.replace(
        "allow_anonymous false",
        &format!("allow_anonymous {is_anonymous}"),
    );
    let mut found = found(&config, Some(acl), version);
    found.retain(|line| line.contains(" a"));
    found
}

fn check_rules(acl: &str, version: Version, expected: &[&str]) {
    assert_eq!(rules(acl, false, version), expected, "{acl}");
}

#[test]
fn rules_for_one_user() {
    let cases: [(&str, &[&str]); 15] = [
        ("topic a/#", &[]),
        ("topic readwrite a/+/b", &[]),
        ("topic read a b", &[]),
        ("topic deny #\ntopic a", &[]),
        ("topic write write", &[]),
        ("topic #", &["low MOSQ-ACL-BROAD a2"]),
        ("topic write +/#", &["low MOSQ-ACL-BROAD a2"]),
        ("topic read #", &["info MOSQ-ACL-BROAD a2"]),
        ("topic read   +", &["info MOSQ-ACL-BROAD a2"]),
        ("topic $CONTROL/#", &["low MOSQ-ACL-CONTROL a2"]),
        ("topic read $CONTROL/#", &[]),
        ("topic $SYS/#", &["info MOSQ-ACL-SYS a2"]),
        ("topic read $SYS/#", &[]),
        // Only the name of a topic.
        ("topic write", &["medium MOSQ-ACL-ACCESS-WORD a2"]),
        ("topic deny", &["medium MOSQ-ACL-ACCESS-WORD a2"]),
    ];
    for (rules, expected) in cases {
        check_rules(&format!("user a b\n{rules}\n"), Version::V2_0, expected);
    }
}

#[test]
fn rules_for_everybody() {
    let client_id = "low MOSQ-ACL-CLIENT-ID a1";
    let placeholder = "medium MOSQ-ACL-PLACEHOLDER a1";
    // For 2.0 and for 2.1.
    let cases: [(&str, &[&str], &[&str]); 11] = [
        ("a/%u/#", &[], &[]),
        ("a/%c/%u", &[], &[]),
        ("a/%c", &[client_id], &[client_id]),
        ("read a/%c", &[client_id], &[client_id]),
        ("a/x%u", &[], &[placeholder]),
        ("a/x%c", &[client_id], &[placeholder, client_id]),
        ("#", &["medium MOSQ-ACL-BROAD a1"], &["medium MOSQ-ACL-BROAD a1"]),
        ("read +/+/#", &["low MOSQ-ACL-BROAD a1"], &["low MOSQ-ACL-BROAD a1"]),
        ("a/b", &["low MOSQ-ACL-PATTERN-FIXED a1"], &["low MOSQ-ACL-PATTERN-FIXED a1"]),
        ("read a", &["info MOSQ-ACL-PATTERN-FIXED a1"], &["info MOSQ-ACL-PATTERN-FIXED a1"]),
        ("$CONTROL/%u", &["medium MOSQ-ACL-CONTROL a1"], &["medium MOSQ-ACL-CONTROL a1"]),
    ];
    for (rule, old, new) in cases {
        let acl = format!("pattern {rule}\n");
        check_rules(&acl, Version::V2_0, old);
        check_rules(&acl, Version::V2_1, new);
    }
}

#[test]
fn a_client_id_that_is_the_user_name() {
    let config = format!("{BASE}use_username_as_clientid true\n");
    let findings = found(&config, Some("pattern a/%c\n"), Version::V2_0);
    assert_eq!(findings, Vec::<String>::new());
}

#[test]
fn a_pattern_does_not_end_a_section() {
    let acl = "user a\ntopic a\npattern b/%u\ntopic #\n";
    check_rules(acl, Version::V2_0, &["low MOSQ-ACL-BROAD a4"]);
}

#[test]
fn deny() {
    let acl = "user a\ntopic a\npattern deny b/%u\n";
    check_rules(acl, Version::V2_0, &["low MOSQ-ACL-PATTERN-DENY a3"]);
    let acl = "user a\ntopic a\ntopic deny a/b\n";
    check_rules(acl, Version::V2_0, &[]);
    check_rules(acl, Version::V1_6, &["medium MOSQ-OPTION-VERSION a3"]);
    check_rules(acl, Version::Unknown, &["info MOSQ-OPTION-VERSION a3"]);
}

#[test]
fn rules_for_clients_without_a_name() {
    let unused = "info MOSQ-ACL-ANONYMOUS-UNUSED a1";
    let anonymous = "low MOSQ-ACL-ANONYMOUS a1";
    let cases: [(&str, &[&str]); 7] = [
        ("topic #", &["medium MOSQ-ACL-BROAD a1"]),
        ("topic read #", &["low MOSQ-ACL-BROAD a1"]),
        ("topic a/b", &[anonymous]),
        ("topic read a", &["info MOSQ-ACL-ANONYMOUS a1"]),
        ("topic $CONTROL/#", &["medium MOSQ-ACL-CONTROL a1", anonymous]),
        ("topic $SYS/#", &["info MOSQ-ACL-SYS a1", anonymous]),
        ("topic deny a\nuser a\ntopic a", &[]),
    ];
    for (acl, expected) in cases {
        assert_eq!(rules(acl, true, Version::V2_0), expected, "{acl}");
        if !expected.is_empty() {
            check_rules(acl, Version::V2_0, &[unused]);
        }
    }
    // Counted, not repeated.
    check_rules("topic a\ntopic b\n", Version::V2_0, &[unused]);
}

#[test]
fn no_rule() {
    for acl in ["", "\n  \n", "# topic a\n", "user a\n"] {
        check_rules(acl, Version::V2_0, &["medium MOSQ-ACL-EMPTY a0"]);
    }
}

#[test]
fn lines_that_are_refused() {
    for (line, expected) in [
        ("topics a", "medium MOSQ-ACL-LINE a3"),
        ("Topic a", "medium MOSQ-ACL-LINE a3"),
        ("topic", "medium MOSQ-ACL-LINE a3"),
        ("pattern   ", "medium MOSQ-ACL-LINE a3"),
        ("user", "medium MOSQ-ACL-LINE a3"),
        ("topic reed a", "medium MOSQ-ACL-LINE a3"),
        ("topic READ a", "medium MOSQ-ACL-LINE a3"),
        ("topic a # comment", "medium MOSQ-ACL-LINE a3"),
        ("topic read a # comment", "medium MOSQ-ACL-LINE a3"),
        ("topic a#", "medium MOSQ-ACL-LINE a3"),
        ("topic read #/a", "medium MOSQ-ACL-LINE a3"),
        ("  # comment", "medium MOSQ-COMMENT-INDENTED a3"),
        ("topic\tread a", "medium MOSQ-TAB a3"),
        ("a \0", "high MOSQ-NUL-BYTE a3"),
    ] {
        check_rules(&format!("user a\ntopic a\n{line}\n"), Version::V2_0, &[expected]);
    }
    let acl = "\u{FEFF}user a\ntopic a\n";
    check_rules(acl, Version::V2_0, &["medium MOSQ-BYTE-ORDER-MARK a1"]);
}

#[test]
fn blanks_that_do_not_matter() {
    let acl = "  user   a \t\r\n topic   read    a/b \r\n\t\r\n";
    check_rules(acl, Version::V2_0, &[]);
}
