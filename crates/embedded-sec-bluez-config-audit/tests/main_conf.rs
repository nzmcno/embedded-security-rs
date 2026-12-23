//! Judgement of `main.conf`.

mod common;

use common::{after, check, instead, MAIN_DEFAULTS, QUIET};
use embedded_sec_bluez_config_audit::ConfigFile::Main;

#[test]
fn quiet_and_default() {
    assert_eq!(check(Main, Some(88), QUIET), "");
    assert_eq!(check(Main, Some(88), ""), MAIN_DEFAULTS);
    // A line with `#` is a default, not a setting.
    let comments = QUIET.replace('\n', "\n#");
    assert_eq!(check(Main, Some(88), &comments), MAIN_DEFAULTS);
}

#[test]
fn discoverable() {
    for (value, expected) in [
        ("0", "medium DISCOVERABLE-UNLIMITED 11"),
        ("", "medium DISCOVERABLE-UNLIMITED 11"),
        ("0x0", "medium DISCOVERABLE-UNLIMITED 11"),
        ("-1", "medium DISCOVERABLE-UNLIMITED 11"),
        ("99999999999999999999", "medium DISCOVERABLE-UNLIMITED 11"),
        ("86400", "medium DISCOVERABLE-UNLIMITED 11"),
        ("86399", "low DISCOVERABLE-LONG 11"),
        ("3601", "low DISCOVERABLE-LONG 11"),
        ("3600", ""),
        ("180", ""),
        ("1", ""),
        // The default of 180 seconds is in effect.
        ("0 # always", "medium VALUE-REFUSED 11"),
        ("0 ", "medium VALUE-REFUSED 11"),
        ("never", "medium VALUE-REFUSED 11"),
        ("\\s0", "medium VALUE-REFUSED 11"),
    ] {
        let lines = format!("[General]\nDiscoverableTimeout={value}");
        assert_eq!(after(&lines), expected, "{value:?}");
    }
}

#[test]
fn pairable() {
    for (line, expected) in [
        ("AlwaysPairable=true", "high PAIRABLE-WITHOUT-AGENT 11"),
        ("AlwaysPairable = 1 ", "high PAIRABLE-WITHOUT-AGENT 11"),
        ("AlwaysPairable=false", ""),
        ("AlwaysPairable=yes", "medium VALUE-REFUSED 11"),
    ] {
        assert_eq!(after(&format!("[General]\n{line}")), expected, "{line:?}");
    }
    for (value, expected) in [
        ("0", "low PAIRABLE-UNLIMITED 2"),
        ("86400", "low PAIRABLE-UNLIMITED 2"),
        ("86399", ""),
        ("60s", "medium VALUE-REFUSED 2, low PAIRABLE-UNLIMITED 0"),
    ] {
        let line = format!("PairableTimeout={value}");
        assert_eq!(instead("PairableTimeout=60", &line), expected, "{value:?}");
    }
}

#[test]
fn repairing() {
    for (value, expected) in [
        ("never", ""),
        ("confirm", "low REPAIRING-ASKS 11"),
        ("always", "high REPAIRING-WITHOUT-QUESTION 11"),
        ("Always", "medium VALUE-REFUSED 11"),
        ("never # x", "medium VALUE-REFUSED 11"),
        ("true", "medium VALUE-REFUSED 11"),
    ] {
        let lines = format!("[General]\nJustWorksRepairing = {value}");
        assert_eq!(after(&lines), expected, "{value:?}");
    }
}

#[test]
fn keys() {
    for (value, expected) in [
        ("off", "medium SECURE-CONNECTIONS-OFF 5"),
        ("on", "info SECURE-CONNECTIONS-OPTIONAL 5"),
        ("only ", "medium VALUE-REFUSED 5, info SECURE-CONNECTIONS-OPTIONAL 0"),
        ("true", "medium VALUE-REFUSED 5, info SECURE-CONNECTIONS-OPTIONAL 0"),
    ] {
        let line = format!("SecureConnections={value}");
        assert_eq!(instead("SecureConnections=only", &line), expected, "{value:?}");
    }
    for (value, expected) in [
        ("0", "info SHORT-KEYS-ALLOWED 7"),
        ("15", "info SHORT-KEYS-ALLOWED 7"),
        ("0x10", ""),
        ("17", "medium VALUE-REFUSED 7, info SHORT-KEYS-ALLOWED 0"),
        ("6", "medium VALUE-REFUSED 7, info SHORT-KEYS-ALLOWED 0"),
        ("128", "medium VALUE-REFUSED 7, info SHORT-KEYS-ALLOWED 0"),
    ] {
        let line = format!("KeySize={value}");
        assert_eq!(instead("KeySize=16", &line), expected, "{value:?}");
    }
    assert_eq!(after("[General]\nDebugKeys=true"), "medium DEBUG-KEYS-KEPT 11");
    assert_eq!(after("[General]\nDebugKeys=0"), "");
    assert_eq!(after("[CSIS]\nEncryption=false"), "low SET-KEY-READABLE 11");
    assert_eq!(after("[CSIS]\nEncryption=yes"), "medium VALUE-REFUSED 11");
}

#[test]
fn address_and_transport() {
    for (value, expected) in [
        ("off", "info FIXED-ADDRESS 4"),
        ("on", ""),
        ("network", ""),
        ("limited-device", "low PRIVACY-NOT-FOR-MODE 4"),
        ("limited-network", "low PRIVACY-NOT-FOR-MODE 4"),
        // The documentation means two spellings by this.
        ("network/on", "medium VALUE-REFUSED 4, info FIXED-ADDRESS 0"),
        ("true", "medium VALUE-REFUSED 4, info FIXED-ADDRESS 0"),
    ] {
        let line = format!("Privacy={value}");
        assert_eq!(instead("Privacy=device", &line), expected, "{value:?}");
    }
    for (value, expected) in [
        ("bredr", ""),
        ("dual", "info BOTH-TRANSPORTS 3"),
        ("LE", "medium VALUE-REFUSED 3, info BOTH-TRANSPORTS 0"),
    ] {
        let line = format!("ControllerMode={value}");
        assert_eq!(instead("ControllerMode=le", &line), expected, "{value:?}");
    }
    let limited = QUIET
        .replace("ControllerMode=le", "ControllerMode=dual")
        .replace("Privacy=device", "Privacy=limited-device");
    assert_eq!(check(Main, Some(88), &limited), "info BOTH-TRANSPORTS 3");
}

#[test]
fn interfaces() {
    for (line, expected) in [
        ("Experimental=true", "low EXPERIMENTAL-ON 11"),
        ("Experimental=false", ""),
        ("Experimental=*", "medium VALUE-REFUSED 11"),
        ("KernelExperimental=true", "low KERNEL-EXPERIMENTAL-ON 11"),
        ("KernelExperimental=TRUE", "low KERNEL-EXPERIMENTAL-ON 11"),
        (
            "KernelExperimental=15c0a148-c273-11ea-b3de-0242ac130004",
            "low KERNEL-EXPERIMENTAL-ON 11",
        ),
        ("KernelExperimental=false", ""),
        ("KernelExperimental=1", "medium VALUE-REFUSED 11"),
        ("Testing=true", "medium TESTING-ON 11"),
    ] {
        assert_eq!(after(&format!("[General]\n{line}")), expected, "{line:?}");
    }
    for (value, expected) in [
        ("read-write", "low SERVICES-WRITABLE 11"),
        ("read-only", ""),
        ("no", ""),
        ("true", "medium VALUE-REFUSED 11"),
    ] {
        let lines = format!("[GATT]\nExportClaimedServices={value}");
        assert_eq!(after(&lines), expected, "{value:?}");
    }
}

#[test]
fn gatt_security() {
    for (value, alone, with_testing) in [
        ("auto", "", "medium TESTING-ON 13"),
        (
            "low",
            "medium GATT-SECURITY-IGNORED 11",
            "medium TESTING-ON 13, high GATT-PERMISSIONS-OFF 11",
        ),
        (
            "1",
            "medium GATT-SECURITY-IGNORED 11",
            "medium TESTING-ON 13, high GATT-PERMISSIONS-OFF 11",
        ),
        ("high", "medium GATT-SECURITY-IGNORED 11", "medium TESTING-ON 13"),
        (
            "none",
            "medium VALUE-REFUSED 11",
            "medium TESTING-ON 13, medium VALUE-REFUSED 11",
        ),
    ] {
        let lines = format!("[GATT]\nSecurity={value}");
        assert_eq!(after(&lines), alone, "{value:?}");
        let lines = format!("{lines}\n[General]\nTesting=true");
        assert_eq!(after(&lines), with_testing, "{value:?}");
    }
}

#[test]
fn start() {
    for (value, expected) in [
        ("true", "info POWERED-AT-START 9"),
        ("no", "medium VALUE-REFUSED 9, info POWERED-AT-START 0"),
    ] {
        let line = format!("AutoEnable={value}");
        assert_eq!(instead("AutoEnable=false", &line), expected, "{value:?}");
    }
}
