//! Audits of `hostapd.conf`.

mod common;

use common::{hostapd, with, EAP_AP, PSK_AP, SAE_AP};
use embedded_sec_hostapd_config_audit::{audit_hostapd, FindingKind, Severity};

const NOTHING: [&str; 0] = [];

/// Audits [`SAE_AP`] with more lines at its end. The first one is line 9.
fn sae_and(more: &str) -> Vec<String> {
    hostapd(format!("{SAE_AP}{more}\n"))
}

#[test]
fn good_configurations() {
    assert_eq!(hostapd(SAE_AP), NOTHING);
    assert_eq!(hostapd(EAP_AP), NOTHING);
    assert!(audit_hostapd::<0>(SAE_AP.as_bytes()).is_empty());
}

#[test]
fn nothing_is_an_open_network() {
    let expected = ["OPEN 0:1", "CLIENTS-NOT-ISOLATED 0:1"];
    assert_eq!(hostapd(""), expected);
    assert_eq!(hostapd("# wpa=2\n\n"), expected);
}

#[test]
fn the_name_and_value_of_wpa_must_be_exact() {
    for (line, expected) in [
        ("wpa=2 # comment", &[][..]),
        ("wpa=02", &[]),
        ("#wpa=2", &["OPEN-DESPITE-SETTINGS 0:1"]),
        ("wpa=0", &["OPEN-DESPITE-SETTINGS 3:1"]),
        (" wpa=2", &["KEY-SPACES 3:1", "OPEN-DESPITE-SETTINGS 0:1"]),
        ("wpa = 2", &["KEY-SPACES 3:1", "OPEN-DESPITE-SETTINGS 0:1"]),
        ("WPA=2", &["KEY-UNKNOWN 3:1", "OPEN-DESPITE-SETTINGS 0:1"]),
        ("wpa 2", &["LINE-MALFORMED 3:1", "OPEN-DESPITE-SETTINGS 0:1"]),
        ("=2", &["LINE-MALFORMED 3:1", "OPEN-DESPITE-SETTINGS 0:1"]),
        (" # wpa=2", &["LINE-MALFORMED 3:1", "OPEN-DESPITE-SETTINGS 0:1"]),
        ("wpa=yes", &["NUMBER-UNCLEAR(wpa) 3:1", "OPEN-DESPITE-SETTINGS 3:1"]),
        ("wpa=\"2\"", &["NUMBER-UNCLEAR(wpa) 3:1", "OPEN-DESPITE-SETTINGS 3:1"]),
        ("wpa=4", &["VALUE-RANGE(wpa) 3:1"]),
        ("wpa=0\nwpa=2", &["SETTING-REPEATED(wpa) 4:1"]),
    ] {
        assert_eq!(hostapd(with(SAE_AP, "wpa=2", line)), expected, "{line}");
    }
}

#[test]
fn ciphers_and_their_default() {
    // The first new line is line 6.
    for (more, expected) in [
        ("", &["TKIP-DEFAULT 2:1"][..]),
        ("rsn_pairwise=CCMP", &[]),
        ("wpa_pairwise=CCMP", &[]),
        // WPA2 does not use the first line.
        ("wpa_pairwise=TKIP\nrsn_pairwise=CCMP", &[]),
        ("wpa_pairwise=TKIP CCMP", &["TKIP 6:1"]),
        ("rsn_pairwise=CCMP\ngroup_cipher=TKIP", &["TKIP 7:1"]),
        ("rsn_pairwise=AES", &["VALUE-MALFORMED(rsn_pairwise) 6:1"]),
    ] {
        let mut expected = expected.to_vec();
        expected.extend(["PSK-ONLY 2:1", "MFP-OPTIONAL 5:1"]);
        assert_eq!(hostapd(format!("{PSK_AP}{more}\n")), expected, "{more}");
    }
}

#[test]
fn wpa1() {
    let text = with(PSK_AP, "wpa=2", "wpa=3");
    assert_eq!(
        hostapd(format!("{text}wpa_pairwise=TKIP\nrsn_pairwise=CCMP\n")),
        ["WPA1 2:1", "TKIP 6:1", "PSK-ONLY 2:1", "MFP-OPTIONAL 5:1"]
    );
}

#[test]
fn passphrases_and_keys() {
    let text = format!("{PSK_AP}rsn_pairwise=CCMP\n");
    let line = "wpa_passphrase=correct horse battery staple";
    let key = "f0e1d2c3b4a59687".repeat(4);
    for (new, expected) in [
        ("wpa_passphrase=secret passphrase", "SECRET-EXAMPLE(wpa_passphrase) 3:1"),
        ("wpa_passphrase=\"password\"", "SECRET-EXAMPLE(wpa_passphrase) 3:1"),
        ("wpa_passphrase=synthetic", "SECRET-WEAK(wpa_passphrase) 3:1"),
        ("wpa_passphrase=seven77", "VALUE-MALFORMED(wpa_passphrase) 3:1"),
        ("wpa_psk=0123", "VALUE-MALFORMED(wpa_psk) 3:1"),
        ("wpa_psk_file=/etc/example.psk", "SECRET-NOT-JUDGED(wpa_psk_file) 3:1"),
        ("wpa_psk_radius=3", "SECRET-NOT-JUDGED(wpa_psk_radius) 3:1"),
    ] {
        assert_eq!(
            hostapd(with(&text, line, new)),
            [expected, "PSK-ONLY 2:1", "MFP-OPTIONAL 5:1"],
            "{new}"
        );
    }
    assert_eq!(
        hostapd(with(&text, line, &format!("wpa_psk={key}"))),
        ["PSK-ONLY 2:1", "MFP-OPTIONAL 5:1"]
    );
    assert_eq!(
        hostapd(format!("{text}wpa_psk={key}\n")),
        ["SETTING-REPEATED(wpa_psk) 7:1", "PSK-ONLY 2:1", "MFP-OPTIONAL 5:1"]
    );
    assert_eq!(
        hostapd(with(&text, line, "#")),
        ["PSK-ONLY 2:1", "SECRET-MISSING(wpa_passphrase) 2:1", "MFP-OPTIONAL 5:1"]
    );
}

#[test]
fn passwords_for_sae() {
    let line = "sae_password=correct horse battery staple";
    let key = format!("wpa_psk={}", "f0e1d2c3b4a59687".repeat(4));
    for (new, expected) in [
        ("wpa_passphrase=correct horse battery staple", &[][..]),
        ("sae_password=correct horse battery staple|id=", &[]),
        ("#", &["SECRET-MISSING(sae_password) 4:1"]),
        (key.as_str(), &["SECRET-MISSING(sae_password) 4:1"]),
        (
            "wpa_passphrase=correct horse battery staple\nsae_password_psk=1",
            &["SECRET-MISSING(sae_password) 4:1"],
        ),
        // Only the part before the option counts.
        (
            "sae_password=short|id=a long name that is no secret",
            &["SECRET-WEAK(sae_password) 7:1"],
        ),
        ("sae_password_file=/etc/example.sae", &["SECRET-NOT-JUDGED(sae_password_file) 7:1"]),
    ] {
        assert_eq!(hostapd(with(SAE_AP, line, new)), expected, "{new}");
    }
}

#[test]
fn key_management() {
    let sae = "wpa_key_mgmt=SAE";
    for (new, expected) in [
        (
            "wpa_key_mgmt=SAE WPA-PSK",
            &["TRANSITION 4:1", "SECRET-MISSING(wpa_passphrase) 4:1"][..],
        ),
        ("wpa_key_mgmt=OWE", &["OWE-UNAUTHENTICATED 4:1"]),
        ("wpa_key_mgmt=WPA-EAP", &["EAP-WITHOUT-IEEE8021X 4:1"]),
        ("wpa_key_mgmt=DPP", &["VALUE-NOT-JUDGED(wpa_key_mgmt) 4:1"]),
        ("wpa_key_mgmt=", &["VALUE-NOT-JUDGED(wpa_key_mgmt) 4:1"]),
        ("wpa_key_mgmt=WPA3", &["VALUE-MALFORMED(wpa_key_mgmt) 4:1"]),
        ("security_profiles=1", &["SETTING-NOT-JUDGED 4:1"]),
    ] {
        assert_eq!(hostapd(with(SAE_AP, sae, new)), expected, "{new}");
    }
}

#[test]
fn management_frames() {
    for (new, expected) in [
        ("ieee80211w=1", "MFP-NOT-REQUIRED 6:1"),
        ("ocv=1", "MFP-NOT-REQUIRED 6:1"),
        ("#", "MFP-NOT-REQUIRED 0:1"),
    ] {
        assert_eq!(hostapd(with(SAE_AP, "ieee80211w=2", new)), [expected], "{new}");
    }
    for (new, expected) in [
        ("ieee80211w=0", "MFP-OFF 6:1"),
        ("ieee80211w=0\nocv=1", "MFP-OPTIONAL 7:1"),
        ("ocv=1\nieee80211w=0", "MFP-OFF 7:1"),
        ("#", "MFP-OFF 0:1"),
    ] {
        assert_eq!(hostapd(with(EAP_AP, "ieee80211w=2", new)), [expected], "{new}");
    }
}

#[test]
fn login_with_802_1x() {
    assert_eq!(
        hostapd(with(EAP_AP, "wpa=2", "#")),
        ["DOT1X-WITHOUT-WPA 2:1"]
    );
    assert_eq!(
        hostapd(with(EAP_AP, "long synthetic radius secret", "testing123")),
        ["SECRET-EXAMPLE(auth_server_shared_secret) 9:1"]
    );
}

#[test]
fn every_bss_is_judged_by_itself() {
    let text = format!(
        "{SAE_AP}bss=guest\nssid=guest\nap_isolate=1\nbss=old\nwep_key0=1234567890\nbss=\n"
    );
    assert_eq!(
        hostapd(text),
        [
            "OPEN 9:2",
            "VALUE-MALFORMED(bss) 14:3",
            "WEP 13:3",
            "CLIENTS-NOT-ISOLATED 12:3"
        ]
    );
    // The same setting in two networks is no repetition.
    let second = with(SAE_AP, "interface=wlan0", "bss=second");
    assert_eq!(hostapd(format!("{SAE_AP}{second}")), NOTHING);
}

#[test]
fn wep() {
    assert_eq!(sae_and("wep_key1=\"abcde\""), ["WEP-WITH-WPA 9:1"]);
    assert_eq!(sae_and("wep_key1=\"abcde\"\nwep_key1="), NOTHING);
    assert_eq!(
        sae_and("wep_key1=\"abcde\"\nwep_key1=\"fghij\""),
        ["VALUE-MALFORMED(wep_key1) 10:1", "WEP-WITH-WPA 10:1"]
    );
}

#[test]
fn wps() {
    let wps = "wps_state=2\nap_pin=12345670\nconfig_methods=label display";
    assert_eq!(
        sae_and(wps),
        ["WPS 9:1", "WPS-LABEL 11:1", "AP-PIN-EXAMPLE 10:1"]
    );
    assert_eq!(
        sae_and("wps_state=2\nap_pin=87654325"),
        ["WPS 9:1", "AP-PIN-STATIC 10:1"]
    );
    assert_eq!(
        sae_and("wps_state=2\nap_pin=12345670\nap_setup_locked=1"),
        ["WPS 9:1", "AP-PIN-LOCKED 10:1"]
    );
    // An empty value removes the PIN.
    assert_eq!(sae_and("wps_state=2\nap_pin="), ["WPS 9:1"]);
    assert_eq!(
        sae_and("wps_state=2\nap_pin=12345670\nap_pin="),
        ["SETTING-REPEATED(ap_pin) 11:1", "WPS 9:1"]
    );
    // Without WPS, the PIN has no effect.
    assert_eq!(sae_and("wps_state=0\nap_pin=12345670"), NOTHING);
}

#[test]
fn six_ghz() {
    assert_eq!(sae_and("op_class=131"), NOTHING);
    // TKIP is also refused if only group traffic uses it.
    assert_eq!(
        sae_and("op_class=131\ngroup_cipher=TKIP"),
        ["TKIP 10:1", "6GHZ-REFUSED 0:1"]
    );
    let text = format!("{PSK_AP}rsn_pairwise=CCMP\n");
    let mut expected = vec!["PSK-ONLY 2:1", "MFP-OPTIONAL 5:1"];
    assert_eq!(hostapd(format!("{text}op_class=125\n")), expected);
    expected.push("6GHZ-REFUSED 0:1");
    assert_eq!(hostapd(format!("{text}op_class=137\n")), expected);
}

#[test]
fn other_drivers() {
    assert_eq!(hostapd("driver=wired\nieee8021x=1\n"), ["NOT-WIFI 0:0"]);
    assert_eq!(
        hostapd("driver=wired\ndriver=nl80211\nap_isolate=1\n"),
        ["OPEN 0:1"]
    );
}

#[test]
fn single_lines() {
    for (line, expected) in [
        ("ssid=\"example\"", &["SSID-QUOTES 9:1"][..]),
        ("ctrl_interface=udp:8877", &["CONTROL-UDP 9:1"]),
        ("ctrl_interface=udp", &["CONTROL-UDP 9:1"]),
        ("ctrl_interface=/run/hostapd", &[]),
        ("ctrl_interface_group=netdev", &["CONTROL-GROUP 9:1"]),
        ("ctrl_interface_group=0", &[]),
        ("eap_server=1", &["SETTING-NOT-JUDGED 9:1"]),
        // The old name of the same setting.
        ("eap_authenticator=1", &["SETTING-NOT-JUDGED 9:1"]),
        ("wmm_ac_bk_cwmin=4", &[]),
        ("made_up=1", &["KEY-UNKNOWN 9:1"]),
        ("wep_key_len_unicast=13", &[]),
        ("ap_isolate=0", &["SETTING-REPEATED(ap_isolate) 9:1", "CLIENTS-NOT-ISOLATED 9:1"]),
    ] {
        assert_eq!(sae_and(line), expected, "{line}");
    }
}

#[test]
fn encodings() {
    assert_eq!(hostapd(format!("\u{FEFF}{SAE_AP}")), ["BYTE-ORDER-MARK 1:0"]);
    assert_eq!(hostapd(SAE_AP.replace('\n', "\r\n")), ["CARRIAGE-RETURN 1:0"]);
    assert_eq!(hostapd(b"\xFF\xFEw\0p\0a\0"), ["UTF16 0:0"]);
    assert_eq!(sae_and("# \u{1B}[2K"), ["CONTROL-CHAR 9:1"]);
    // Everything from the NUL on is lost.
    assert_eq!(
        hostapd(with(SAE_AP, "wpa=2", "wpa=2\0 x")),
        ["CONTROL-CHAR 3:1"]
    );
}

#[test]
fn a_long_line_continues_as_another_line() {
    let comment = "#".repeat(4095);
    assert_eq!(sae_and(&comment), NOTHING);
    assert_eq!(
        sae_and(&format!("{comment}wpa=0")),
        [
            "LINE-TOO-LONG 9:1",
            "SETTING-REPEATED(wpa) 9:1",
            "OPEN-DESPITE-SETTINGS 9:1"
        ]
    );
}

#[test]
fn severity_and_message() {
    let findings = audit_hostapd::<1>(b"ssid=example\n");
    let first = findings.iter().next().unwrap();
    assert_eq!(
        first.to_string(),
        "[high] HCA-OPEN: network 1: open network, no encryption"
    );
    assert_eq!(findings.dropped(), 1);
    assert_eq!(findings.contains(FindingKind::ClientsNotIsolated), None);
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}
