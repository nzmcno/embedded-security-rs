//! The main file and the fallback file together.

mod common;

use common::{found, with, CLIENT, GO_CLIENT, NEWEST_CLIENT, NEWEST_CONNECT};
use embedded_sec_mender_config_audit::{audit_client, audit_connect, Source, Version};

fn both(main: &str, fallback: &str, version: Option<Version>) -> String {
    let [main, fallback] = [main, fallback].map(|text| Source::Text(text.as_bytes()));
    found::<64>(&audit_client(main, fallback, version))
}

#[test]
fn the_fallback_file_fills_in() {
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(both("{}", CLIENT, version), "");
        assert_eq!(
            both(CLIENT, "{\"SkipVerify\": true}", version),
            "high CERT-NOT-CHECKED f1"
        );
    }
}

#[test]
fn the_main_file_wins() {
    let main = with(CLIENT, &[(4, ", \"SkipVerify\": false")]);
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(
            both(&main, "{\"SkipVerify\": true}", version),
            "info FALLBACK-REPLACED f1"
        );
    }
    // A value that does not count replaces nothing.
    let main = with(CLIENT, &[(4, ", \"SkipVerify\": \"no\"")]);
    assert_eq!(
        both(&main, "{\"SkipVerify\": true}", NEWEST_CLIENT),
        "medium VALUE-TYPE 4, high CERT-NOT-CHECKED f1"
    );
}

#[test]
fn lists_are_replaced_as_a_whole() {
    let servers = r#""Servers": [{"ServerURL": "https://a.fleet.internal"}],"#;
    let main = with(CLIENT, &[(2, servers)]);
    let fallback = r#"{"Servers": [{"ServerURL": "http://b.fleet.internal"}]}"#;
    assert_eq!(both(&main, fallback, NEWEST_CLIENT), "info FALLBACK-REPLACED f1");
}

#[test]
fn keys_in_both_files() {
    let list = r#"{"ArtifactVerifyKeys": ["/etc/mender/b.pem"]}"#;
    let single = r#"{"ArtifactVerifyKey": "/etc/mender/b.pem"}"#;
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(both(CLIENT, list, version), "high VERIFY-KEYS-CONFLICT 3");
        // The other way round, the list of the main file counts.
        let main = with(CLIENT, &[(3, "\"ArtifactVerifyKeys\": [\"/etc/mender/a.pem\"]")]);
        assert_eq!(both(&main, single, version), "");
    }

    let replaced = "info FALLBACK-REPLACED f1";
    assert_eq!(both(CLIENT, single, NEWEST_CLIENT), replaced);
    assert_eq!(both(CLIENT, single, Some(Version::new(3, 4, 0))), replaced);
    assert_eq!(
        both(CLIENT, single, GO_CLIENT),
        "info FALLBACK-REPLACED f1, high VERIFY-KEYS-CONFLICT 3"
    );
    assert_eq!(
        both(CLIENT, single, None),
        "info FALLBACK-REPLACED f1, medium VERIFY-KEYS-CONFLICT 3, medium SIGNATURE-BYPASS, \
         low POLL-TOO-OFTEN"
    );
}

/// The client checks this value in each file.
#[test]
fn a_refused_value_in_the_fallback_file() {
    let main = with(CLIENT, &[(4, ", \"DeviceTier\": \"system\"")]);
    assert_eq!(
        both(&main, "{\"DeviceTier\": \"big\"}", NEWEST_CLIENT),
        "info FALLBACK-REPLACED f1, high VALUE-UNKNOWN f1"
    );
    assert_eq!(
        both(&main, "{\"DeviceTier\": \"micro\"}", NEWEST_CLIENT),
        "info FALLBACK-REPLACED f1"
    );
}

#[test]
fn servers_in_both_files() {
    let list = r#"{"Servers": [{"ServerURL": "https://b.fleet.internal"}]}"#;
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(both(CLIENT, list, version), "high SERVERS-CONFLICT 2");
    }
    let servers = r#""Servers": [{"ServerURL": "https://a.fleet.internal"}],"#;
    let main = with(CLIENT, &[(2, servers)]);
    let single = r#"{"ServerURL": "http://b.fleet.internal"}"#;
    assert_eq!(both(&main, single, NEWEST_CLIENT), "");
    assert_eq!(
        both(&main, single, GO_CLIENT),
        "high SERVERS-CONFLICT f1, high PLAIN-HTTP f1"
    );
}

#[test]
fn a_damaged_file_leaves_defaults_open() {
    assert_eq!(both("{", CLIENT, NEWEST_CLIENT), "high SYNTAX 1");
    assert_eq!(both("{}", "{", NEWEST_CLIENT), "high SYNTAX f1");
    // An empty list is no default. It counts whatever the other file says.
    let main = with(CLIENT, &[(3, "\"ArtifactVerifyKeys\": []")]);
    assert_eq!(both(&main, "{", NEWEST_CLIENT), "high SYNTAX f1, high UNSIGNED 3");
}

#[test]
fn sections_are_merged() {
    let main = r#"{"User": "support", "PortForward": {"Disable": true},
        "Limits": {"Enabled": true, "FileTransfer": {"MaxFileSize": 1000000}}}"#;
    let fallback = r#"{"Limits": {"FileTransfer": {"Chroot": "/data/exchange"}}}"#;
    let [main, fallback] = [main, fallback].map(|text| Source::Text(text.as_bytes()));
    let findings = audit_connect::<64>(main, fallback, NEWEST_CONNECT);
    assert_eq!(found(&findings), "info TERMINAL-ON");
    let findings = audit_connect::<64>(main, Source::Absent, NEWEST_CONNECT);
    assert_eq!(found(&findings), "info TERMINAL-ON, high FILES-ROOT-OPEN 2");
}
