//! Judgement of `input.conf` and `network.conf`.

mod common;

use common::{check, input};
use embedded_sec_bluez_config_audit::ConfigFile::{Input, Network};

#[test]
fn unbonded_input_by_default() {
    // The default changed with 5.71.
    let before = "high UNBONDED-INPUT-BY-DEFAULT 0, info AUTOMATIC-INPUT-PAIRING 0";
    let since = "info AUTOMATIC-INPUT-PAIRING 0";
    assert_eq!(check(Input, Some(55), ""), before);
    assert_eq!(check(Input, Some(70), ""), before);
    assert_eq!(check(Input, Some(71), ""), since);
    assert_eq!(check(Input, Some(88), ""), since);
    assert_eq!(check(Input, None, ""), before);
    // LEAutoSecurity came with 5.55.
    assert_eq!(check(Input, Some(54), ""), "high UNBONDED-INPUT-BY-DEFAULT 0");
}

#[test]
fn unbonded_input() {
    for (line, old, new) in [
        ("ClassicBondedOnly=true", "", ""),
        ("ClassicBondedOnly = 1", "", ""),
        (
            "ClassicBondedOnly=false",
            "high UNBONDED-INPUT 2",
            "high UNBONDED-INPUT 2",
        ),
        (
            "ClassicBondedOnly=yes",
            "medium VALUE-REFUSED 2, high UNBONDED-INPUT-BY-DEFAULT 0",
            "medium VALUE-REFUSED 2",
        ),
        (
            "ClassicBondedOnly=true # x",
            "medium VALUE-REFUSED 2, high UNBONDED-INPUT-BY-DEFAULT 0",
            "medium VALUE-REFUSED 2",
        ),
        (
            "#ClassicBondedOnly=true",
            "high UNBONDED-INPUT-BY-DEFAULT 0",
            "",
        ),
        (
            "ClassicBondedonly=true",
            "medium KEY-MISSPELLED 2, high UNBONDED-INPUT-BY-DEFAULT 0",
            "medium KEY-MISSPELLED 2",
        ),
    ] {
        let lines = format!("{line}\nLEAutoSecurity=false");
        assert_eq!(input(Some(66), &lines), old, "{line:?}, 5.66");
        assert_eq!(input(Some(88), &lines), new, "{line:?}, 5.88");
    }
}

#[test]
fn input_before_the_setting() {
    // 5.53 has no such setting, so it cannot help.
    assert_eq!(
        input(Some(53), "ClassicBondedOnly=true"),
        "medium KEY-NOT-IN-VERSION 2, high UNBONDED-INPUT-BY-DEFAULT 0"
    );
    assert_eq!(
        input(None, "ClassicBondedOnly=true\nLEAutoSecurity=false"),
        "medium KEY-NEEDS-VERSION 2, info KEY-NEEDS-VERSION 3"
    );
}

#[test]
fn automatic_input_pairing() {
    let with = |value: &str| {
        input(
            Some(88),
            &format!("ClassicBondedOnly=true\nLEAutoSecurity={value}"),
        )
    };
    assert_eq!(with("true"), "info AUTOMATIC-INPUT-PAIRING 3");
    assert_eq!(with("false"), "");
    assert_eq!(
        with("no"),
        "medium VALUE-REFUSED 3, info AUTOMATIC-INPUT-PAIRING 0"
    );
}

#[test]
fn settings_without_a_judgement() {
    let lines = "IdleTimeout=30\nUserspaceHID=persist\nClassicBondedOnly=true\nLEAutoSecurity=0";
    assert_eq!(input(Some(88), lines), "");
}

#[test]
fn network() {
    for (line, expected) in [
        ("", ""),
        ("#DisableSecurity=true", ""),
        ("DisableSecurity=false", ""),
        ("DisableSecurity=true", "high NETWORK-UNENCRYPTED 2"),
        ("DisableSecurity=1", "high NETWORK-UNENCRYPTED 2"),
        ("DisableSecurity=yes", "medium VALUE-REFUSED 2"),
        ("DisableSecurity=False", "medium VALUE-REFUSED 2"),
    ] {
        let text = format!("[General]\n{line}\n");
        for minor in [Some(22), Some(88), None] {
            assert_eq!(check(Network, minor, &text), expected, "{line:?}");
        }
    }
    assert_eq!(check(Network, Some(88), ""), "");
}
