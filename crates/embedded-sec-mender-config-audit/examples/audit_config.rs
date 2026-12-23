//! Audits a configuration that looks safer than it is.
//!
//! A real program reads both texts from the files.

use embedded_sec_mender_config_audit::{audit_client, Findings, Severity, Source, Version};

const MAIN: &str = r#"{
    "ServerURL": "https://updates.fleet.internal",
    "HttpsClient": { "SkipVerify": false },
    "ArtifactVerifyKey": "/etc/mender/verify.pem",
    "UpdatePollIntervalSeconds": 5
}"#;

const FALLBACK: &str = r#"{
    "skipverify": true,
    "TenantToken": "eyJh.eyJz.c2ln"
}"#;

fn main() {
    let findings: Findings<32> = audit_client(
        Source::Text(MAIN.as_bytes()),
        Source::Text(FALLBACK.as_bytes()),
        Some(Version::new(5, 0, 2)),
    );
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found",
    };
    println!("{verdict}");
}
