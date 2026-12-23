//! The typical files of the README.

mod common;

use common::{check, MAIN_DEFAULTS};
use embedded_sec_bluez_config_audit::ConfigFile::{Input, Main};

/// A speaker that anybody may use at any time.
const OPEN_SPEAKER: &str = "[General]
Name = Speaker
Class = 0x200414
DiscoverableTimeout = 0
AlwaysPairable = true
JustWorksRepairing = always
FastConnectable = true

[Policy]
AutoEnable=true
";

/// A sensor that is reached over LE only.
const SENSOR: &str = "# Sensor, LE only
[General]
Name = Sensor
ControllerMode = le
DiscoverableTimeout = 60
PairableTimeout = 60
Privacy = device
SecureConnections = only
JustWorksRepairing = never

[GATT]
KeySize = 16

[Policy]
AutoEnable = true
";

/// The same after somebody added a remark in the style of another format.
const BROKEN_SENSOR: &str = "; Sensor, LE only
[General]
Privacy = device
SecureConnections = only
";

#[test]
fn defaults() {
    assert_eq!(check(Main, Some(88), ""), MAIN_DEFAULTS);
    assert_eq!(
        check(Input, Some(66), ""),
        "high UNBONDED-INPUT-BY-DEFAULT 0, info AUTOMATIC-INPUT-PAIRING 0"
    );
}

#[test]
fn open_speaker() {
    assert_eq!(
        check(Main, Some(66), OPEN_SPEAKER),
        "medium DISCOVERABLE-UNLIMITED 4, high PAIRABLE-WITHOUT-AGENT 5, \
         low PAIRABLE-UNLIMITED 0, high REPAIRING-WITHOUT-QUESTION 6, \
         info SECURE-CONNECTIONS-OPTIONAL 0, info BOTH-TRANSPORTS 0, info FIXED-ADDRESS 0, \
         info SHORT-KEYS-ALLOWED 0, info POWERED-AT-START 10"
    );
}

#[test]
fn sensor() {
    assert_eq!(check(Main, Some(88), SENSOR), "info POWERED-AT-START 15");
    assert_eq!(
        check(Main, Some(88), BROKEN_SENSOR),
        format!("high FILE-REFUSED 1, {MAIN_DEFAULTS}")
    );
}
