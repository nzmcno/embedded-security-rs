//! What depends on the release, and what happens without one.

mod common;

use common::{check, short, MAIN_DEFAULTS, QUIET};
use embedded_sec_bluez_config_audit::{
    audit, BluezVersion,
    ConfigFile::{Input, Main},
    Findings,
};

/// Findings of `main.conf` with these lines, without those that defaults give.
fn set(minor: Option<u8>, lines: &str) -> String {
    check(Main, minor, lines)
        .split(", ")
        .filter(|finding| !finding.ends_with(" 0"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn changed_defaults() {
    // AutoEnable is on since 5.65. Up to 5.50, BlueZ pairs without an agent.
    let without_power = MAIN_DEFAULTS.replace(", info POWERED-AT-START 0", "");
    let without_agent = format!("high PAIRABLE-WITHOUT-AGENT 0, {without_power}");
    assert_eq!(check(Main, Some(22), ""), without_agent);
    assert_eq!(check(Main, Some(50), ""), without_agent);
    assert_eq!(check(Main, Some(51), ""), without_power);
    assert_eq!(check(Main, Some(64), ""), without_power);
    assert_eq!(check(Main, Some(65), ""), MAIN_DEFAULTS);
    // Without a release, the worst of both.
    let worst = format!("high PAIRABLE-WITHOUT-AGENT 0, {MAIN_DEFAULTS}");
    assert_eq!(check(Main, None, ""), worst);
}

#[test]
fn pairing_without_an_agent() {
    let off = "[General]\nAlwaysPairable=false\n";
    // The setting has an effect since 5.51, so before it cannot help.
    for minor in [22, 46, 47, 50] {
        let findings = check(Main, Some(minor), off);
        assert!(
            findings.starts_with("medium KEY-NOT-IN-VERSION 2, high PAIRABLE-WITHOUT-AGENT 0"),
            "5.{minor}"
        );
    }
    for minor in [51, 88] {
        assert!(!check(Main, Some(minor), off).contains("PAIRABLE-WITHOUT-AGENT"));
    }
    let unknown = check(Main, None, off);
    assert!(unknown.starts_with("medium KEY-NEEDS-VERSION 2, low PAIRABLE-UNLIMITED 0"));
    assert!(!unknown.contains("PAIRABLE-WITHOUT-AGENT"));
}

#[test]
fn errors_of_a_few_releases_with_numbers() {
    // 5.69 refuses every timeout, also a good one.
    let timeouts = "[General]\nPairableTimeout=60\nDiscoverableTimeout=0\n";
    let refused = "medium VALUE-REFUSED 3, medium VALUE-REFUSED 2, low PAIRABLE-UNLIMITED 0";
    assert!(check(Main, Some(69), timeouts).starts_with(refused));
    for minor in [68, 70] {
        assert_eq!(set(Some(minor), timeouts), "medium DISCOVERABLE-UNLIMITED 3");
    }
    assert_eq!(
        set(None, timeouts),
        "medium DISCOVERABLE-UNLIMITED 3, info VALUE-NEEDS-VERSION 2"
    );
    // 5.67 and 5.68 accept only the largest key size.
    let short = "[GATT]\nKeySize=15\n";
    for minor in [67, 68] {
        assert_eq!(set(Some(minor), short), "medium VALUE-REFUSED 2");
        assert_eq!(set(Some(minor), "[GATT]\nKeySize=16\n"), "");
    }
    for minor in [Some(66), Some(69), None] {
        assert_eq!(set(minor, short), "info SHORT-KEYS-ALLOWED 2");
    }
}

#[test]
fn key_of_a_device_set() {
    // The default was off from 5.67 to 5.70. It matters only if there is a key.
    let by_default = "low SET-KEY-READABLE 0";
    let key = "[CSIS]\nSIRK=0123456789abcdef0123456789abcdef\n";
    for minor in [Some(67), Some(70), None] {
        assert!(check(Main, minor, key).contains(by_default), "{minor:?}");
        assert!(!check(Main, minor, "[CSIS]\nSize=2\n").contains(by_default));
        let encrypted = format!("{key}Encryption=true\n");
        assert!(!check(Main, minor, &encrypted).contains("SET-KEY-READABLE"));
        // The documentation of 5.67 to 5.69 has this value.
        let refused = check(Main, minor, &format!("{key}Encryption=yes\n"));
        assert!(refused.contains("medium VALUE-REFUSED 3, low SET-KEY-READABLE 0"));
    }
    for minor in [71, 88] {
        assert!(!check(Main, Some(minor), key).contains("SET-KEY-READABLE"));
    }
}

#[test]
fn releases_that_were_not_compared() {
    for (version, expected) in [
        (
            BluezVersion::new(5, 21),
            "low VERSION-UNCHECKED 0, high UNBONDED-INPUT-BY-DEFAULT 0",
        ),
        (
            BluezVersion::new(4, 101),
            "low VERSION-UNCHECKED 0, high UNBONDED-INPUT-BY-DEFAULT 0",
        ),
        (
            BluezVersion::new(5, 89),
            "low VERSION-UNCHECKED 0, info AUTOMATIC-INPUT-PAIRING 0",
        ),
        (
            BluezVersion::new(6, 0),
            "low VERSION-UNCHECKED 0, info AUTOMATIC-INPUT-PAIRING 0",
        ),
    ] {
        let findings: Findings<8> = audit(Input, b"", Some(version));
        assert_eq!(short(&findings), expected, "{version:?}");
    }
}

#[test]
fn keys_and_their_first_release() {
    for (section, key, value, first) in [
        ("General", "ControllerMode", "le", 25),
        ("Policy", "AutoEnable", "false", 35),
        ("General", "Privacy", "device", 43),
        ("GATT", "KeySize", "16", 51),
        ("General", "JustWorksRepairing", "never", 54),
        ("General", "Experimental", "false", 59),
        ("General", "KernelExperimental", "false", 65),
        ("General", "SecureConnections", "only", 67),
        ("CSIS", "Encryption", "true", 67),
        ("General", "Testing", "false", 76),
        ("GATT", "ExportClaimedServices", "no", 80),
        ("GATT", "Security", "auto", 87),
    ] {
        let lines = format!("[{section}]\n{key}={value}\n");
        let refused = "medium KEY-NOT-IN-VERSION 2";
        assert_eq!(set(Some(first - 1), &lines), refused, "{key}");
        assert_eq!(set(Some(first), &lines), "", "{key}");
    }
    let lines = "[General]\nAlwaysPairable=true\n";
    assert_eq!(set(Some(50), lines), "medium KEY-NOT-IN-VERSION 2");
    assert_eq!(set(Some(51), lines), "high PAIRABLE-WITHOUT-AGENT 2");
    assert_eq!(set(None, lines), "high PAIRABLE-WITHOUT-AGENT 2");
}

#[test]
fn numbers_are_read_differently() {
    let unlimited = "medium DISCOVERABLE-UNLIMITED 2";
    let refused = "medium VALUE-REFUSED 2";
    let ambiguous = "medium VALUE-NEEDS-VERSION 2";
    for (value, old, new, unknown) in [
        ("0", unlimited, unlimited, unlimited.to_string()),
        ("0 # always", unlimited, refused, ambiguous.to_string()),
        ("0x0", refused, unlimited, format!("{ambiguous}, {unlimited}")),
        ("", refused, unlimited, format!("{ambiguous}, {unlimited}")),
        ("x", refused, refused, refused.to_string()),
        // 100 or 64 seconds.
        ("0100", "", "", ambiguous.to_string()),
    ] {
        let lines = format!("[General]\nDiscoverableTimeout={value}\n");
        assert_eq!(set(Some(66), &lines), old, "{value:?}, 5.66");
        assert_eq!(set(Some(67), &lines), new, "{value:?}, 5.67");
        assert_eq!(set(None, &lines), unknown, "{value:?}, unknown");
    }
}

#[test]
fn privacy_and_experimental_are_read_differently() {
    let privacy = "[General]\nPrivacy=network\n";
    assert_eq!(set(Some(62), privacy), "medium VALUE-REFUSED 2");
    assert_eq!(set(Some(63), privacy), "");
    assert_eq!(
        set(None, privacy),
        "medium VALUE-NEEDS-VERSION 2, info KEY-NEEDS-VERSION 2"
    );
    // A list only from 5.62 to 5.64.
    let list = "[General]\nExperimental=*\n";
    assert_eq!(set(Some(61), list), "medium VALUE-REFUSED 2");
    assert_eq!(set(Some(62), list), "low EXPERIMENTAL-ON 2");
    assert_eq!(set(Some(64), list), "low EXPERIMENTAL-ON 2");
    assert_eq!(set(Some(65), list), "medium VALUE-REFUSED 2");
    assert_eq!(set(None, list), "medium VALUE-NEEDS-VERSION 2");
    // In these releases, `0` switches the interfaces on as well.
    let zero = "[General]\nExperimental=0\n";
    assert_eq!(set(Some(61), zero), "");
    assert_eq!(set(Some(63), zero), "low EXPERIMENTAL-ON 2");
    assert_eq!(set(Some(65), zero), "");
    assert_eq!(set(None, zero), "medium VALUE-NEEDS-VERSION 2");
}

#[test]
fn a_good_file_without_a_release() {
    assert_eq!(
        check(Main, None, QUIET),
        "high PAIRABLE-WITHOUT-AGENT 0, info VALUE-NEEDS-VERSION 2, \
         info KEY-NEEDS-VERSION 5, info KEY-NEEDS-VERSION 3, info KEY-NEEDS-VERSION 4, \
         info KEY-NEEDS-VERSION 7"
    );
}
