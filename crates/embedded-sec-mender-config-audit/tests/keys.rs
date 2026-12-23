//! Keys for the signatures of artifacts.

mod common;

use common::{client_and, client_with, GO_CLIENT, NEWEST_CLIENT};
use embedded_sec_mender_config_audit::Version;

/// Findings for one setting in line 3 instead of the key.
fn keys(setting: &str, version: Option<Version>) -> String {
    client_with(&[(3, setting)], version)
}

#[test]
fn missing() {
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(keys(r#""TenantToken": """#, version), "high UNSIGNED");
        assert_eq!(keys(r#""ArtifactVerifyKeys": []"#, version), "high UNSIGNED 3");
    }
    // A typing error in the name.
    assert_eq!(
        keys(r#""ArtifactVerifiyKey": "/etc/mender/verify.pem""#, NEWEST_CLIENT),
        "medium KEY-UNKNOWN 3, high UNSIGNED"
    );
}

#[test]
fn a_list_that_is_none() {
    let null = r#""ArtifactVerifyKeys": null"#;
    assert_eq!(keys(null, NEWEST_CLIENT), "high UNSIGNED 3");
    assert_eq!(keys(null, GO_CLIENT), "high UNSIGNED");
    let text = r#""ArtifactVerifyKeys": "/etc/mender/verify.pem""#;
    assert_eq!(keys(text, NEWEST_CLIENT), "medium VALUE-TYPE 3, high UNSIGNED 3");
    // The client refuses the file, so nothing is installed.
    assert_eq!(keys(text, GO_CLIENT), "high VALUE-TYPE 3");
    assert_eq!(keys(text, None), "medium SETTING-VERSION 3, high VALUE-TYPE 3");
}

#[test]
fn versions_of_the_list() {
    let list = r#""ArtifactVerifyKeys": ["/etc/mender/a.pem", "/etc/mender/b.pem"]"#;
    assert_eq!(keys(list, NEWEST_CLIENT), "");
    assert_eq!(keys(list, Some(Version::new(3, 5, 0))), "");
    assert_eq!(
        keys(list, Some(Version::new(3, 4, 0))),
        "medium SETTING-IGNORED 3, high UNSIGNED"
    );
    assert_eq!(
        keys(list, None),
        "medium SETTING-VERSION 3, medium SIGNATURE-BYPASS, low POLL-TOO-OFTEN"
    );
}

#[test]
fn empty_paths() {
    let single = r#""ArtifactVerifyKey": """#;
    assert_eq!(keys(single, NEWEST_CLIENT), "high VERIFY-KEY-EMPTY 3");
    assert_eq!(keys(single, GO_CLIENT), "high VERIFY-KEY-EMPTY 3");
    let list = r#""ArtifactVerifyKeys": ["/etc/mender/a.pem", ""]"#;
    assert_eq!(keys(list, NEWEST_CLIENT), "high VERIFY-KEY-EMPTY 3");
}

#[test]
fn single_key_and_list() {
    let list = r#""ArtifactVerifyKeys": ["/etc/mender/b.pem"]"#;
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(client_and(list, version), "high VERIFY-KEYS-CONFLICT 3");
    }
    // This version does not know the list.
    assert_eq!(
        client_and(list, Some(Version::new(3, 4, 0))),
        "medium SETTING-IGNORED 4"
    );
}

#[test]
fn paths() {
    for (path, expected) in [
        ("/tmp/verify.pem", "high PATH-TEMPORARY 3"),
        ("verify.pem", "high PATH-UNCLEAR 3"),
        // The client takes only files here.
        ("pkcs11:object=verify", "high PATH-UNCLEAR 3"),
        ("MFkwEwYHKoZIzj0CAQYI", "high PATH-UNCLEAR 3"),
        ("/etc/mender/../verify.pem", "medium PATH-UNCLEAR 3"),
        ("/home/user/verify.pem", "low PATH-SHARED 3"),
        ("/data/mender/verify.pem", ""),
    ] {
        let single = format!("\"ArtifactVerifyKey\": \"{path}\"");
        let list = format!("\"ArtifactVerifyKeys\": [\"{path}\"]");
        for version in [NEWEST_CLIENT, GO_CLIENT] {
            assert_eq!(keys(&single, version), expected, "{path}");
            assert_eq!(keys(&list, version), expected, "{path}");
        }
    }
}

/// CVE-2025-67903
#[test]
fn versions_with_a_weak_check() {
    let retry = (4, r#", "RetryPollIntervalSeconds": 300"#);
    let quiet = |version| client_with(&[retry], version);
    for (major, minor, patch) in [(4, 0, 0), (4, 0, 7), (5, 0, 3)] {
        let version = Some(Version::new(major, minor, patch));
        assert_eq!(quiet(version), "medium SIGNATURE-BYPASS");
    }
    assert_eq!(quiet(Some(Version::new(5, 0, 4))), "");
    assert_eq!(quiet(GO_CLIENT), "");
    // Without a key there is no check to get around.
    assert_eq!(
        keys(r#""TenantToken": """#, Some(Version::new(4, 0, 0))),
        "high UNSIGNED"
    );
}
