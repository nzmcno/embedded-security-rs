//! The typical configurations and the example of the README.

mod common;

use common::{client, connect, NEWEST_CLIENT, NEWEST_CONNECT};
use embedded_sec_mender_config_audit::{
    audit_client, audit_connect, Findings, Severity, Source, Version,
};

fn worst(text: &str, is_client: bool) -> Option<Severity> {
    let main = Source::Text(text.as_bytes());
    let findings: Findings<32> = if is_client {
        audit_client(main, Source::Absent, NEWEST_CLIENT)
    } else {
        audit_connect(main, Source::Absent, NEWEST_CONNECT)
    };
    findings.highest_severity()
}

#[test]
fn only_server_and_token() {
    let text = r#"{
        "ServerURL": "https://hosted.mender.io",
        "TenantToken": "eyJh.eyJz.c2ln"
    }"#;
    assert_eq!(client(text, NEWEST_CLIENT), "high UNSIGNED, info TENANT-TOKEN 3");
}

#[test]
fn a_careful_client() {
    let text = r#"{
        "Servers": [{"ServerURL": "https://hosted.mender.io"}],
        "TenantToken": "eyJh.eyJz.c2ln",
        "ServerCertificate": "/etc/mender/server.crt",
        "ArtifactVerifyKeys": ["/etc/mender/current.pem", "/etc/mender/next.pem"],
        "HttpsClient": {"Certificate": "/data/mender/c.pem", "Key": "pkcs11:object=k"},
        "Security": {"AuthPrivateKey": "pkcs11:object=k"},
        "UpdatePollIntervalSeconds": 1800,
        "InventoryPollIntervalSeconds": 28800,
        "RetryPollIntervalSeconds": 300,
        "DaemonLogLevel": "info"
    }"#;
    assert_eq!(
        client(text, NEWEST_CLIENT),
        "info SERVER-CERT-ADDED 4, info TENANT-TOKEN 3"
    );
    assert_eq!(worst(text, true), Some(Severity::Info));
}

#[test]
fn a_demonstration() {
    let text = r#"{
        "ServerURL": "https://docker.mender.io",
        "ServerCertificate": "/usr/share/doc/mender/demo.crt",
        "UpdatePollIntervalSeconds": 5,
        "InventoryPollIntervalSeconds": 5,
        "RetryPollIntervalSeconds": 30
    }"#;
    assert_eq!(
        client(text, NEWEST_CLIENT),
        "high UNSIGNED, medium EXAMPLE-VALUE 2, low PATH-SHARED 3, medium EXAMPLE-VALUE 3, \
         info SERVER-CERT-ADDED 3, low POLL-TOO-OFTEN 4, low POLL-TOO-OFTEN 5, \
         low POLL-TOO-OFTEN 6"
    );
}

#[test]
fn terminal_only() {
    let text = r#"{
        "User": "support",
        "FileTransfer": {"Disable": true},
        "PortForward": {"Disable": true}
    }"#;
    assert_eq!(connect(text, NEWEST_CONNECT), "info TERMINAL-ON");
    assert_eq!(worst(text, false), Some(Severity::Info));
}

#[test]
fn the_shipped_way_of_remote_access() {
    let text = "{\"ShellCommand\": \"/bin/bash\", \"User\": \"root\"}";
    assert_eq!(
        connect(text, NEWEST_CONNECT),
        "high TERMINAL-ROOT 1, high FILES-NO-LIMITS, medium PORT-FORWARD-ON"
    );
}

#[test]
fn everything_off() {
    let text = r#"{
        "User": "nobody",
        "Terminal": {"Disable": true},
        "FileTransfer": {"Disable": true},
        "PortForward": {"Disable": true}
    }"#;
    assert_eq!(connect(text, NEWEST_CONNECT), "");
}

/// The same texts as in the README and in `examples/audit_config.rs`.
#[test]
fn the_example() {
    let main = r#"{
    "ServerURL": "https://updates.fleet.internal",
    "HttpsClient": { "SkipVerify": false },
    "ArtifactVerifyKey": "/etc/mender/verify.pem",
    "UpdatePollIntervalSeconds": 5
}"#;
    let fallback = r#"{
    "skipverify": true,
    "TenantToken": "eyJh.eyJz.c2ln"
}"#;
    let [main, fallback] = [main, fallback].map(|text| Source::Text(text.as_bytes()));
    let version = Some(Version::new(5, 0, 2));
    let findings: Findings<32> = audit_client(main, fallback, version);
    let texts: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert_eq!(
        texts,
        [
            "[medium] MENDER-KEY-MISPLACED: main file, line 3: \
             known name in the wrong place, the program ignores it without a message",
            "[medium] MENDER-SIGNATURE-BYPASS: \
             CVE-2025-67903 in the check of signatures, update to 5.0.4 or newer",
            "[high] MENDER-CERT-NOT-CHECKED: fallback file, line 2: \
             SkipVerify is on, anybody on the way can act as the server",
            "[info] MENDER-TENANT-TOKEN: fallback file, line 3: \
             token of the tenant, keep this text secret",
            "[low] MENDER-POLL-TOO-OFTEN: main file, line 5: UpdatePollIntervalSeconds: \
             less than a minute or no pause, set a longer time",
            "[low] MENDER-POLL-TOO-OFTEN: RetryPollIntervalSeconds: \
             less than a minute or no pause, set a longer time",
        ]
    );
}
