//! The form of the text: encoding, JSON, names, types, versions, secrets.

mod common;

use common::{client, client_and, client_with, with, CLIENT, CONNECT, GO_CLIENT, NEWEST_CLIENT};
use embedded_sec_mender_config_audit::{
    audit_client, FindingKind, Findings, Key, Source, Version,
};

/// Split, so that no tool takes this file for one with a key.
const KEY_HEADER: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");

#[test]
fn the_quiet_text() {
    assert_eq!(client(CLIENT, NEWEST_CLIENT), "");
    assert_eq!(client(CLIENT, GO_CLIENT), "");
    assert_eq!(client(CLIENT, None), "medium SIGNATURE-BYPASS, low POLL-TOO-OFTEN");
}

#[test]
fn damaged_json() {
    let comma = r#"  "ArtifactVerifyKey": "/etc/mender/verify.pem","#;
    assert_eq!(client("", NEWEST_CLIENT), "high SYNTAX 1");
    assert_eq!(client_with(&[(3, comma)], NEWEST_CLIENT), "high SYNTAX 5");
    assert_eq!(client_with(&[(1, "{ // x")], NEWEST_CLIENT), "high SYNTAX 1");
    assert_eq!(client_with(&[(5, "}}")], NEWEST_CLIENT), "high SYNTAX 5");
    // What stands before the error is judged, what is missing is not.
    assert_eq!(
        client("{\"SkipVerify\": true,", NEWEST_CLIENT),
        "high SYNTAX 1, high CERT-NOT-CHECKED 1"
    );
}

#[test]
fn other_formats() {
    for text in ["[]", "5", "null", "\"a\""] {
        assert_eq!(client(text, NEWEST_CLIENT), "high FORMAT 1", "{text}");
    }
    assert_eq!(client("{}\0", NEWEST_CLIENT), "high FORMAT");
    let utf16 = Source::Text(b"\xFF\xFE{}");
    let findings: Findings<4> = audit_client(utf16, Source::Absent, NEWEST_CLIENT);
    assert_eq!(common::found(&findings), "high FORMAT");
}

#[test]
fn byte_order_mark() {
    let text = format!("\u{FEFF}{CLIENT}");
    assert_eq!(client(&text, NEWEST_CLIENT), "low BYTE-ORDER-MARK 1");
    assert_eq!(client(&text, GO_CLIENT), "high BYTE-ORDER-MARK 1");
}

#[test]
fn limits_of_this_crate() {
    let spaces = " ".repeat(256 * 1024);
    assert_eq!(client(&spaces, NEWEST_CLIENT), "high SYNTAX 1");
    assert_eq!(client(&(spaces + " "), NEWEST_CLIENT), "high TOO-LONG");

    let nested = |depth: usize| format!("\"x\": {}{}", "[".repeat(depth), "]".repeat(depth));
    // The outermost object is one level.
    assert_eq!(client_and(&nested(15), NEWEST_CLIENT), "medium KEY-UNKNOWN 4");
    assert_eq!(
        client_and(&nested(16), NEWEST_CLIENT),
        "high TOO-DEEP 4, medium KEY-UNKNOWN 4"
    );
}

#[test]
fn another_file() {
    assert_eq!(client(CONNECT, NEWEST_CLIENT), "high OTHER-FILE");
    assert_eq!(client("{\"a\": 1, \"b\": {}}", NEWEST_CLIENT), "high OTHER-FILE");
    // An empty object is a valid configuration with all defaults.
    assert_eq!(client("{}", NEWEST_CLIENT), "high UNSIGNED, medium SERVER-MISSING");
}

#[test]
fn unknown_and_misplaced_names() {
    let settings = r#""Foo": 1, "Bar": 2, "Chroot": "/", "HttpsClient": {"SkipVerify": true}"#;
    let text = with(CLIENT, &[(4, &format!(", {settings}"))]);
    assert_eq!(
        client(&text, NEWEST_CLIENT),
        "medium KEY-UNKNOWN 4, medium KEY-MISPLACED 4"
    );
    let source = Source::Text(text.as_bytes());
    let findings: Findings<8> = audit_client(source, Source::Absent, NEWEST_CLIENT);
    let counts: Vec<u32> = findings.iter().map(|finding| finding.count).collect();
    assert_eq!(counts, [2, 2]);
}

#[test]
fn escapes_and_letter_case_hide_no_name() {
    for name in ["SKIPVERIFY", r"\u0053kipVerify", r"skip\u0056erify"] {
        let setting = format!("\"{name}\": true");
        for version in [NEWEST_CLIENT, GO_CLIENT] {
            assert_eq!(client_and(&setting, version), "high CERT-NOT-CHECKED 4", "{name}");
        }
    }
}

#[test]
fn letters_that_only_look_alike() {
    for name in ["\u{17F}kipVerify", r"s\u212AipVerify"] {
        let setting = format!("\"{name}\": true");
        assert_eq!(client_and(&setting, NEWEST_CLIENT), "medium KEY-LOOKALIKE 4");
        assert_eq!(
            client_and(&setting, GO_CLIENT),
            "medium KEY-LOOKALIKE 4, high CERT-NOT-CHECKED 4"
        );
        assert_eq!(
            client_and(&setting, None),
            "medium KEY-LOOKALIKE 4, medium SIGNATURE-BYPASS, high CERT-NOT-CHECKED 4, \
             low POLL-TOO-OFTEN"
        );
    }
}

#[test]
fn repeated_names() {
    assert_eq!(
        client_and(r#""SkipVerify": false, "skipVerify": true"#, NEWEST_CLIENT),
        "medium KEY-REPEATED 4, high CERT-NOT-CHECKED 4"
    );
    let text = with(CLIENT, &[(4, ", \"SkipVerify\": true,\n\"SkipVerify\": false")]);
    let source = Source::Text(text.as_bytes());
    let findings: Findings<8> = audit_client(source, Source::Absent, NEWEST_CLIENT);
    assert_eq!(common::found(&findings), "medium KEY-REPEATED 5");
    let repeated = findings.iter().next().unwrap();
    assert_eq!(repeated.kind, FindingKind::KeyRepeated(Key::SkipVerify));
    assert_eq!(repeated.related, Some(4));
}

#[test]
fn types() {
    for (setting, newest, go) in [
        (r#""SkipVerify": "true""#, "medium VALUE-TYPE 4", "high VALUE-TYPE 4"),
        (r#""SkipVerify": null"#, "", ""),
        (r#""HttpsClient": []"#, "medium VALUE-TYPE 4", "high VALUE-TYPE 4"),
        (r#""HttpsClient": 1"#, "medium VALUE-TYPE 4", "high VALUE-TYPE 4"),
        (r#""UpdatePollIntervalSeconds": 1800.0"#, "", "high VALUE-TYPE 4"),
        (
            r#""UpdatePollIntervalSeconds": 3000000000"#,
            "medium VALUE-TYPE 4",
            "high VALUE-TYPE 4",
        ),
    ] {
        assert_eq!(client_and(setting, NEWEST_CLIENT), newest, "{setting}");
        assert_eq!(client_and(setting, GO_CLIENT), go, "{setting}");
    }
    // A wrong type does not hide the value from the other checks.
    assert_eq!(
        client_and(r#""UpdatePollIntervalSeconds": 5.0"#, None),
        "high VALUE-TYPE 4, medium SIGNATURE-BYPASS, low POLL-TOO-OFTEN 4"
    );
}

#[test]
fn settings_of_other_versions() {
    let tier = r#""DeviceTier": "standard""#;
    let older = Some(Version::new(5, 0, 6));
    assert_eq!(client_and(tier, NEWEST_CLIENT), "");
    assert_eq!(client_and(tier, older), "low SETTING-IGNORED 4");
    assert_eq!(
        client_and(tier, None),
        "low SETTING-VERSION 4, medium SIGNATURE-BYPASS, low POLL-TOO-OFTEN"
    );
    // One finding for the section, none for its settings.
    let section = r#""DBus": {"Enabled": true}"#;
    assert_eq!(client_and(section, NEWEST_CLIENT), "low SETTING-IGNORED 4");
    assert_eq!(client_and(section, GO_CLIENT), "");
}

#[test]
fn versions_that_were_not_compared() {
    assert_eq!(
        client(CLIENT, Some(Version::new(6, 1, 0))),
        "low VERSION-UNCHECKED"
    );
    assert_eq!(client(CLIENT, Some(Version::OLDEST_CLIENT)), "");
}

#[test]
fn misleading_characters() {
    let path = r#""UpdateLogPath": "/data/\u202elog""#;
    assert_eq!(client_and(path, NEWEST_CLIENT), "medium MISLEADING-CHAR 4");
}

#[test]
fn secrets() {
    let key = format!("\"x\": \"{KEY_HEADER}\\nMII\"");
    assert_eq!(
        client_and(&key, NEWEST_CLIENT),
        "medium KEY-UNKNOWN 4, high PRIVATE-KEY-IN-TEXT 4"
    );
    // Also in the part that cannot be read.
    let damaged = format!("\"x\": {KEY_HEADER} pin-value=1");
    assert_eq!(
        client_and(&damaged, NEWEST_CLIENT),
        "high SYNTAX 4, medium KEY-UNKNOWN 4, high PRIVATE-KEY-IN-TEXT 4, medium PIN-IN-TEXT 4"
    );
    let pin = r#""Security": {"AuthPrivateKey": "pkcs11:object=device?pin-value=1234"}"#;
    assert_eq!(client_and(pin, NEWEST_CLIENT), "medium PIN-IN-TEXT 4");
}

#[test]
fn files_that_are_absent_or_unknown() {
    let main = Source::Text(CLIENT.as_bytes());
    let findings: Findings<8> = audit_client(main, Source::NotSupplied, NEWEST_CLIENT);
    assert_eq!(common::found(&findings), "medium FILE-NOT-SUPPLIED f");
    // Nothing is said about defaults.
    let findings: Findings<8> =
        audit_client(Source::NotSupplied, Source::Text(b"{}"), NEWEST_CLIENT);
    assert_eq!(common::found(&findings), "medium FILE-NOT-SUPPLIED");
    let findings: Findings<8> = audit_client(Source::Absent, Source::Absent, NEWEST_CLIENT);
    assert_eq!(
        common::found(&findings),
        "high UNSIGNED, medium SERVER-MISSING"
    );
}
