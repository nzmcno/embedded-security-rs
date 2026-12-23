//! Repositories and configuration of apk.

mod common;

use common::{check_apk_config, check_one};
use embedded_sec_package_source_audit::Format::ApkRepositories;

#[test]
fn repositories() {
    for (text, expected) in [
        ("https://example.org/alpine/v3.22/main", ""),
        ("v3 https://example.org/alpine/v3.22 main community", ""),
        ("ndx https://example.org/a/packages.adb", ""),
        (
            "ndx https://example.org/a/packages.adb main",
            "0:1 medium LINE-BROKEN",
        ),
        (
            "http://example.org/a\nhttp://example.org/b",
            "0:1 low PLAIN-TRANSPORT",
        ),
        ("/srv/packages", "0:1 info LOCAL-SOURCE"),
        ("file:///srv/packages", "0:1 info LOCAL-SOURCE"),
        (
            "@own https://example.org/a",
            "0:1 info TAGGED-SOURCE",
        ),
        (
            "v2 @own http://example.org/a",
            "0:1 low PLAIN-TRANSPORT, 0:1 info TAGGED-SOURCE",
        ),
        (
            "https://own:word@example.org/a",
            "0:1 medium CREDENTIALS",
        ),
        ("@own", "0:1 medium LINE-BROKEN, all low NO-SOURCE"),
        ("nonsense", "0:1 medium LINE-BROKEN, all low NO-SOURCE"),
        ("# https://example.org/a", "all low NO-SOURCE"),
        ("", "all low NO-SOURCE"),
    ] {
        assert_eq!(check_one(ApkRepositories, text).join(", "), expected, "{text}");
    }
}

#[test]
fn branches() {
    let stable = "https://example.org/alpine/v3.22/main";
    let edge = "https://example.org/alpine/edge/main";
    assert_eq!(
        check_one(ApkRepositories, &format!("{stable}\n{edge}")),
        ["0:2 low MIXED-BRANCHES -> 0:1"]
    );
    assert!(check_one(ApkRepositories, edge).is_empty());
    assert_eq!(
        check_one(ApkRepositories, &format!("{stable}\n@edge {edge}")),
        ["0:2 info TAGGED-SOURCE"]
    );
}

#[test]
fn variables() {
    for (text, expected) in [
        ("set mirror=https://example.org\n${mirror}/v3.22/main", ""),
        (
            "set -default mirror=http://example.org\n${mirror}/v3.22/main",
            "0:1 low PLAIN-TRANSPORT",
        ),
        (
            "set mirror=https://own:word@example.org\n$mirror",
            "0:1 medium CREDENTIALS",
        ),
        ("set 1a=b\n$a", "0:1 medium LINE-BROKEN"),
        ("set APK_OWN=b\n$a", "0:1 medium LINE-BROKEN"),
        ("set a\n$a", "0:1 medium LINE-BROKEN"),
    ] {
        assert_eq!(check_one(ApkRepositories, text).join(", "), expected, "{text}");
    }
}

#[test]
fn configuration() {
    for (text, expected) in [
        ("", ""),
        ("# comment\ntimeout 120\nno-cache\ncache-max-age=60", ""),
        ("force-refresh\nno-network\narch x86_64", ""),
        ("allow-untrusted", "0:1 high NO-SIGNATURE-CHECK"),
        ("allow-untrusted=yes", "0:1 high NO-SIGNATURE-CHECK"),
        ("allow-untrusted=no", "0:1 medium VALUE-UNCLEAR"),
        // The manual describes no value, so another one does not switch it off.
        (
            "allow-untrusted=true",
            "0:1 medium VALUE-UNCLEAR, 0:1 high NO-SIGNATURE-CHECK",
        ),
        (
            "allow-untrusted 0",
            "0:1 medium VALUE-UNCLEAR, 0:1 high NO-SIGNATURE-CHECK",
        ),
        (
            "no-check-certificate=1",
            "0:1 medium VALUE-UNCLEAR, 0:1 low CERTIFICATE",
        ),
        ("no-check-certificate=no", "0:1 medium VALUE-UNCLEAR"),
        ("allow_untrusted", "0:1 medium OPTION-MISSPELT"),
        (
            "--allow-untrusted",
            "0:1 medium LINE-BROKEN, 0:1 high NO-SIGNATURE-CHECK",
        ),
        ("check-certificate", ""),
        ("check-certificate=yes", ""),
        ("check-certificate=no", "0:1 low CERTIFICATE"),
        ("no-check-certificate", "0:1 low CERTIFICATE"),
        ("check-certificate=maybe", "0:1 medium VALUE-UNCLEAR"),
        (
            "no-check-certificate\nallow-untrusted",
            "0:2 high NO-SIGNATURE-CHECK, 0:1 high CERTIFICATE",
        ),
        ("keys-dir /etc/own/keys", "0:1 low PLACES-CHANGED"),
        (
            "keys-dir /tmp/keys",
            "0:1 low PLACES-CHANGED, 0:1 high WRITABLE-PLACE",
        ),
        ("repositories-file=/etc/own", "0:1 low PLACES-CHANGED"),
        ("repository http://example.org/a", "0:1 low PLAIN-TRANSPORT"),
        ("cache-dir /tmp/cache", "0:1 low WRITABLE-PLACE"),
        ("uvol-manager /tmp/own", "0:1 high WRITABLE-PLACE"),
        ("force-overwrite", "0:1 low FORCE"),
        ("own 1", "0:1 low OPTION-UNKNOWN"),
    ] {
        assert_eq!(check_apk_config(text).join(", "), expected, "{text}");
    }
}
