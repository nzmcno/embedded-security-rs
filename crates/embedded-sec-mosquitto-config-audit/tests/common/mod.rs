//! Synthetic configurations. Names and paths are made up.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_mosquitto_config_audit::{audit, Finding, Source, Version};

pub const VERSIONS: [Version; 4] = [
    Version::Unknown,
    Version::V1_6,
    Version::V2_0,
    Version::V2_1,
];

/// Eight lines. No finding with [`ACL`] and version 2.0.
pub const BASE: &str = "listener 8883
certfile /etc/mosquitto/server.crt
keyfile /etc/mosquitto/server.key
max_connections 100
max_packet_size 100000
allow_anonymous false
password_file /etc/mosquitto/passwd
acl_file /etc/mosquitto/acl
";

/// Three lines without a finding.
pub const ACL: &str = "user gateway
topic readwrite site/#
pattern readwrite device/%u/#
";

/// Severity, code and place, for example `high MOSQ-ANONYMOUS 1`. Lines of the ACL
/// file have an `a` in front. Line 0 is the text as a whole.
pub fn short(finding: &Finding) -> String {
    let source = match finding.location.source() {
        Source::Config => "",
        Source::Acl => "a",
    };
    let line = finding.location.line().unwrap_or(0);
    format!("{} {} {source}{line}", finding.severity, finding.kind.code())
}

/// The findings for the two texts, with ample capacity.
pub fn found(config: &str, acl: Option<&str>, version: Version) -> Vec<String> {
    let findings = audit::<8, 64>(config.as_bytes(), acl.map(str::as_bytes), version);
    assert_eq!(findings.dropped(), 0);
    findings.iter().map(short).collect()
}

/// Fails unless exactly these findings come, in this order.
pub fn check(config: &str, acl: Option<&str>, version: Version, expected: &[&str]) {
    let found = found(config, acl, version);
    assert_eq!(found, expected, "{version:?}\n{config}\n{acl:?}");
}
