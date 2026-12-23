//! `/etc/config/wireless`.

mod common;

use common::{list, run_with};
use embedded_sec_openwrt_config_audit::{ConfigFile, FindingKind, Policy, Severity};

const KEY: &str = "option key 'green-Lamp-42-river'";

/// Findings for a network with these lines. The first line given is line 2.
fn network(lines: &[&str]) -> Vec<String> {
    let text = format!("config wifi-iface\n{}\n", lines.join("\n"));
    list(ConfigFile::Wireless, &text)
}

#[test]
fn a_good_network() {
    assert!(network(&["option encryption sae", KEY]).is_empty());
    let wpa2 = ["option encryption 'psk2+ccmp'", KEY, "option ieee80211w 1"];
    assert!(network(&wpa2).is_empty());
}

#[test]
fn open_networks() {
    let isolate = "option isolate 1";
    assert_eq!(network(&[isolate]), ["high OWA-WIFI-OPEN 1"]);
    let none = "option encryption none";
    assert_eq!(network(&[none, isolate]), ["high OWA-WIFI-OPEN 2"]);
    assert_eq!(
        network(&[none]),
        ["high OWA-WIFI-OPEN 2", "low OWA-WIFI-ISOLATE-OFF 1"]
    );
    // Joining an open network.
    assert_eq!(
        network(&[none, "option mode sta"]),
        ["medium OWA-WIFI-OPEN 2"]
    );
    assert_eq!(
        network(&["option encryption owe", isolate]),
        ["info OWA-WIFI-OWE 2"]
    );
    assert_eq!(
        network(&["option encryption ''", isolate]),
        ["medium OWA-VALUE-EMPTY 2", "high OWA-WIFI-OPEN 2"]
    );
}

#[test]
fn weak_encryption() {
    let pmf = "option ieee80211w 1";
    for (encryption, expected) in [
        ("wep", vec!["high OWA-WIFI-WEP 2"]),
        ("wep+shared", vec!["high OWA-WIFI-WEP 2"]),
        ("psk", vec!["medium OWA-WIFI-WPA1 2"]),
        ("psk-mixed", vec!["medium OWA-WIFI-WPA1 2"]),
        (
            "psk-mixed+tkip+ccmp",
            vec!["medium OWA-WIFI-WPA1 2", "medium OWA-WIFI-TKIP 2"],
        ),
        ("psk2+tkip", vec!["medium OWA-WIFI-TKIP 2"]),
        ("sae-mixed", vec!["info OWA-WIFI-WPA2-ALLOWED 2"]),
        ("wpa2", vec![]),
        ("PSK2", vec!["high OWA-WIFI-ENCRYPTION-UNCLEAR 2"]),
        ("psk2+", vec!["medium OWA-WIFI-ENCRYPTION-UNCLEAR 2"]),
        ("psk2+none", vec!["high OWA-WIFI-OPEN 2", "low OWA-WIFI-ISOLATE-OFF 1"]),
        ("psk2+rot13", vec!["medium OWA-WIFI-ENCRYPTION-UNCLEAR 2"]),
    ] {
        let line = format!("option encryption '{encryption}'");
        assert_eq!(network(&[line.as_str(), KEY, pmf]), expected, "{encryption}");
    }
}

#[test]
fn frame_protection() {
    for (encryption, level, expected) in [
        ("psk2", None, Some("low OWA-WIFI-PMF-OFF 1")),
        ("psk2", Some("0"), Some("low OWA-WIFI-PMF-OFF 4")),
        ("psk2", Some("2"), None),
        ("sae", Some("0"), Some("medium OWA-WIFI-PMF-CONFLICT 4")),
        ("sae", Some("1"), Some("low OWA-WIFI-PMF-CONFLICT 4")),
        ("sae", Some("2"), None),
        ("sae", Some("yes"), Some("low OWA-VALUE-UNCLEAR 4")),
        ("sae-mixed", Some("0"), Some("medium OWA-WIFI-PMF-CONFLICT 4")),
    ] {
        let encryption = format!("option encryption {encryption}");
        let level = level.map(|level| format!("option ieee80211w {level}"));
        let mut lines = vec![encryption.as_str(), KEY];
        lines.extend(level.as_deref());
        let found: Vec<_> = network(&lines)
            .into_iter()
            .filter(|finding| !finding.contains("WPA2-ALLOWED"))
            .collect();
        assert_eq!(found, Vec::from_iter(expected), "{lines:?}");
    }
}

#[test]
fn keys() {
    let long = "x7".repeat(32);
    let hexadecimal = "a7".repeat(32);
    let example = Some("high OWA-WIFI-KEY-EXAMPLE 3");
    let invalid = Some("medium OWA-WIFI-KEY-INVALID 3");
    let short = Some("medium OWA-WIFI-KEY-SHORT 3");
    // Guesses need the access point.
    let short_sae = Some("low OWA-WIFI-KEY-SHORT 3");
    for (key, wpa2, sae) in [
        ("green-Lamp-42", None, None),
        ("green-Lamp-", short, short_sae),
        ("482915037264", short, short_sae),
        ("4829150372649185", None, None),
        ("PassWord", example, example),
        ("zzzzzzzzzzzzzz", example, example),
        ("Test-Net-0001", example, example),
        ("a1b2c3", invalid, short_sae),
        (long.as_str(), invalid, None),
        (hexadecimal.as_str(), None, None),
    ] {
        for (encryption, expected) in [("psk2", wpa2), ("sae", sae)] {
            let lines = [
                format!("option encryption {encryption}"),
                format!("option key '{key}'"),
                "option ieee80211w 2".to_string(),
                "option ssid 'test-net-0001'".to_string(),
            ];
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            assert_eq!(network(&lines), Vec::from_iter(expected), "{encryption} {key}");
        }
    }
    assert_eq!(
        network(&["option encryption sae"]),
        ["low OWA-WIFI-KEY-MISSING 1"]
    );
}

#[test]
fn wps() {
    let base = ["option encryption sae", KEY];
    for (line, expected) in [
        ("option wps_pushbutton 1", vec!["low OWA-WPS-BUTTON 4"]),
        ("option wps_pushbutton 0", vec![]),
        ("option wps_label 1", vec!["medium OWA-WPS-PIN 4"]),
        ("option wps_pin 12345670", vec!["medium OWA-WPS-PIN 4"]),
        (
            "option wps_pushbutton on",
            vec!["medium OWA-BOOL-UNCLEAR 4", "low OWA-WPS-BUTTON 4"],
        ),
        ("option wps_config 'push_button'", vec!["low OWA-VALUE-UNCLEAR 4"]),
    ] {
        assert_eq!(network(&[base[0], base[1], line]), expected, "{line}");
    }
}

#[test]
fn guest_networks_need_isolation() {
    let lines = ["option encryption sae", KEY, "option network 'GuestNet'"];
    assert_eq!(network(&lines), ["low OWA-WIFI-ISOLATE-OFF 1"]);
}

#[test]
fn networks_that_are_off() {
    let own = "config wifi-iface\noption disabled 1\noption isolate 1\n";
    assert_eq!(
        list(ConfigFile::Wireless, own),
        ["high OWA-WIFI-OPEN 1 off"]
    );
    let findings = run_with(ConfigFile::Wireless, own, &Policy::new());
    assert_eq!(findings.highest_severity(), None);
    assert_eq!(findings.highest_inactive_severity(), Some(Severity::High));
    assert_eq!(findings.contains(FindingKind::WifiOpen), Some(true));

    let radio = |disabled: &str, device: &str| {
        let text = format!(
            "config wifi-device radio0\noption disabled {disabled}\n\
             config wifi-iface\noption device {device}\noption isolate 1\n"
        );
        list(ConfigFile::Wireless, &text)
    };
    assert_eq!(radio("1", "radio0"), ["high OWA-WIFI-OPEN 3 off"]);
    assert_eq!(radio("0", "radio0"), ["high OWA-WIFI-OPEN 3"]);
    assert_eq!(radio("1", "radio1"), ["high OWA-WIFI-OPEN 3"]);
    // Not certain that the radio is off.
    assert_eq!(
        radio("yes", "radio0"),
        ["medium OWA-BOOL-UNCLEAR 2", "high OWA-WIFI-OPEN 3"]
    );
}

#[test]
fn other_modes() {
    assert_eq!(
        network(&["option mode monitor"]),
        ["info OWA-VALUE-UNCLEAR 2"]
    );
    assert_eq!(network(&["option mode mesh"]), ["high OWA-WIFI-OPEN 1"]);
    assert_eq!(
        network(&["option mode bridge", "option isolate 1"]),
        ["low OWA-VALUE-UNCLEAR 2", "high OWA-WIFI-OPEN 1"]
    );
}

#[test]
fn keys_of_single_stations() {
    let text = format!(
        "config wifi-iface\noption encryption sae\n{KEY}\n\
         config wifi-station\noption key 'changeme'\n"
    );
    assert_eq!(
        list(ConfigFile::Wireless, &text),
        ["high OWA-WIFI-KEY-EXAMPLE 5"]
    );
}
