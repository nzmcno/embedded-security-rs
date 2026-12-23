//! Files, partitions, intervals and values of `mender.conf`.

mod common;

use common::{client_and, client_with, GO_CLIENT, NEWEST_CLIENT};
use embedded_sec_mender_config_audit::Version;

fn check(cases: &[(&str, &str, &str)]) {
    for (setting, newest, go) in cases {
        assert_eq!(client_and(setting, NEWEST_CLIENT), *newest, "{setting}");
        assert_eq!(client_and(setting, GO_CLIENT), *go, "{setting}");
    }
}

/// The same result for both versions.
fn check_same(cases: &[(&str, &str)]) {
    for (setting, expected) in cases {
        check(&[(*setting, *expected, *expected)]);
    }
}

#[test]
fn certificate_of_the_device() {
    check_same(&[
        (
            r#""HttpsClient": {"Certificate": "/etc/mender/c.pem", "Key": "/etc/mender/k.pem"}"#,
            "",
        ),
        (
            r#""HttpsClient": {"Certificate": "/etc/mender/c.pem"}"#,
            "medium CLIENT-CERT-INCOMPLETE 4",
        ),
        (
            r#""HttpsClient": {"Certificate": "", "Key": "pkcs11:object=k"}"#,
            "medium CLIENT-CERT-INCOMPLETE 4",
        ),
        (
            r#""HttpsClient": {"Certificate": "/tmp/c.pem", "Key": "/tmp/k.pem"}"#,
            "medium PATH-TEMPORARY 4, high PATH-TEMPORARY 4",
        ),
    ]);
}

#[test]
fn paths() {
    check_same(&[
        (r#""Security": {"AuthPrivateKey": "/data/mender/k.pem"}"#, ""),
        (
            r#""Security": {"AuthPrivateKey": "/boot/k.pem"}"#,
            "low PATH-SHARED 4",
        ),
        (r#""DeviceTypeFile": "/tmp/type""#, "medium PATH-TEMPORARY 4"),
        (r#""DeviceTypeFile": "type""#, "medium PATH-UNCLEAR 4"),
        (r#""UpdateLogPath": "/var/tmp""#, "low PATH-TEMPORARY 4"),
    ]);
}

#[test]
fn partitions() {
    check_same(&[
        (
            r#""RootfsPartA": "/dev/mmcblk0p2", "RootfsPartB": "/dev/mmcblk0p3""#,
            "",
        ),
        (
            r#""RootfsPartA": "/dev/mmcblk0p2", "RootfsPartB": "\/dev\/mmcblk0p2""#,
            "high SAME-PARTITIONS 4",
        ),
        (r#""RootfsPartA": "/dev/mmcblk0p2""#, ""),
    ]);
}

#[test]
fn intervals() {
    let often = "medium POLL-TOO-OFTEN 4";
    check(&[
        (r#""UpdatePollIntervalSeconds": 0"#, often, ""),
        (r#""InventoryPollIntervalSeconds": 0"#, often, ""),
        (r#""UpdatePollIntervalSeconds": -1"#, often, often),
        // Retries stop after a few times.
        (r#""RetryPollIntervalSeconds": 0"#, "low POLL-TOO-OFTEN 4", ""),
    ]);
    check_same(&[
        (r#""RetryPollIntervalSeconds": -1"#, "low POLL-TOO-OFTEN 4"),
        (r#""UpdatePollIntervalSeconds": 5"#, "low POLL-TOO-OFTEN 4"),
        (r#""UpdatePollIntervalSeconds": 59"#, "low POLL-TOO-OFTEN 4"),
        (r#""UpdatePollIntervalSeconds": 60"#, ""),
        (r#""UpdatePollIntervalSeconds": 86400"#, ""),
        (r#""UpdatePollIntervalSeconds": 86401"#, "low POLL-RARE 4"),
        (r#""UpdatePollIntervalSeconds": 604800"#, "low POLL-RARE 4"),
        (r#""UpdatePollIntervalSeconds": 604801"#, "medium POLL-RARE 4"),
        (r#""RetryPollIntervalSeconds": 604801"#, "medium POLL-RARE 4"),
        // Updates do not depend on it.
        (r#""InventoryPollIntervalSeconds": 604801"#, ""),
    ]);
}

/// Some versions retry without a pause if nothing else is said.
#[test]
fn a_missing_interval_for_retries() {
    for (version, has_default) in [
        ((3, 5, 3), true),
        ((4, 0, 7), true),
        ((5, 0, 0), false),
        ((5, 0, 4), false),
        ((5, 0, 5), true),
        ((5, 1, 0), false),
        ((5, 1, 1), true),
    ] {
        let (major, minor, patch) = version;
        let findings = client_with(&[], Some(Version::new(major, minor, patch)));
        let is_found = findings.contains("low POLL-TOO-OFTEN");
        assert_eq!(is_found, !has_default, "{version:?}: {findings}");
    }
    let given = r#""RetryPollIntervalSeconds": 300"#;
    assert_eq!(client_and(given, Some(Version::new(5, 1, 0))), "");
    // Nothing is said about defaults if the text is damaged.
    let damaged = client_with(&[(5, "")], Some(Version::new(5, 1, 0)));
    assert_eq!(damaged, "high SYNTAX 5");
}

#[test]
fn timeouts() {
    let zero = "medium TIMEOUT-ZERO 4";
    check(&[
        (r#""ModuleTimeoutSeconds": 0"#, zero, ""),
        (r#""StateScriptTimeoutSeconds": -5"#, zero, ""),
        (r#""ModuleTimeoutSeconds": 14400"#, "", ""),
    ]);
}

#[test]
fn log_levels() {
    let refused = "high VALUE-UNKNOWN 4";
    let verbose = "low LOG-VERBOSE 4";
    check(&[
        (r#""DaemonLogLevel": "info""#, "", ""),
        (r#""DaemonLogLevel": """#, "", ""),
        (r#""DaemonLogLevel": "debug""#, verbose, verbose),
        (r#""DaemonLogLevel": "Trace""#, refused, verbose),
        (r#""DaemonLogLevel": "warn""#, refused, ""),
        (r#""DaemonLogLevel": "loud""#, refused, "low VALUE-UNKNOWN 4"),
    ]);
}

#[test]
fn fixed_values() {
    let ignored = "low SETTING-IGNORED 4";
    check(&[
        (r#""DeviceTier": "system""#, "", ignored),
        (r#""DeviceTier": "System""#, "high VALUE-UNKNOWN 4", ignored),
        (r#""RetryDownloadCount": 10"#, "", ignored),
        (r#""RetryDownloadCount": 0"#, "medium VALUE-UNKNOWN 4", ignored),
        (r#""RetryDownloadCount": 10001"#, "medium VALUE-UNKNOWN 4", ignored),
    ]);
}
