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
fn power_at_start() {
    // The default changed with 5.65.
    let before = MAIN_DEFAULTS.replace(", info POWERED-AT-START 0", "");
    assert_eq!(check(Main, Some(22), ""), before);
    assert_eq!(check(Main, Some(64), ""), before);
    assert_eq!(check(Main, Some(65), ""), MAIN_DEFAULTS);
    assert_eq!(check(Main, None, ""), MAIN_DEFAULTS);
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
    // This one was missing from 5.47 to 5.50.
    let lines = "[General]\nAlwaysPairable=true\n";
    for minor in [22, 46, 51, 88] {
        assert_eq!(set(Some(minor), lines), "high PAIRABLE-WITHOUT-AGENT 2");
    }
    for minor in [47, 50] {
        assert_eq!(set(Some(minor), lines), "medium KEY-NOT-IN-VERSION 2");
    }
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
}

#[test]
fn a_good_file_without_a_release() {
    assert_eq!(
        check(Main, None, QUIET),
        "info KEY-NEEDS-VERSION 5, info KEY-NEEDS-VERSION 3, info KEY-NEEDS-VERSION 4, \
         info KEY-NEEDS-VERSION 7"
    );
}
