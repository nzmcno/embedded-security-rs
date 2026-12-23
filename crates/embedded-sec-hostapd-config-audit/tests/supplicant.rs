//! Audits of `wpa_supplicant.conf`.

mod common;

use common::{supplicant, with, EAP_CLIENT, PSK_CLIENT, SAE_CLIENT};

const NOTHING: [&str; 0] = [];

#[test]
fn good_configurations() {
    assert_eq!(supplicant(SAE_CLIENT), NOTHING);
    assert_eq!(supplicant(EAP_CLIENT), NOTHING);
    // Carriage returns and comments behind a value are allowed here.
    let text = SAE_CLIENT.replace('\n', " # comment\r\n");
    assert_eq!(supplicant(text), NOTHING);
}

#[test]
fn defaults() {
    let expected = ["LEGACY-DEFAULT 1:1", "PSK-ONLY 1:1", "MFP-OFF 1:1"];
    assert_eq!(supplicant(PSK_CLIENT), expected);
    // `pmf` also counts for networks before it.
    assert_eq!(supplicant(format!("{PSK_CLIENT}pmf=1\n")), expected[..2]);
    assert_eq!(supplicant(format!("pmf=2\n{PSK_CLIENT}")), ["LEGACY-DEFAULT 2:1", "PSK-ONLY 2:1"]);
    assert_eq!(
        supplicant(format!("{PSK_CLIENT}pmf=3\n")),
        ["LEGACY-DEFAULT 1:1", "PSK-ONLY 1:1", "VALUE-RANGE(pmf) 5:0"]
    );
    let text = with(PSK_CLIENT, "\tssid", "\tproto=RSN\n\tpairwise=CCMP\n\tgroup=CCMP\n\tssid");
    assert_eq!(supplicant(text), ["PSK-ONLY 1:1", "MFP-OFF 1:1"]);
}

#[test]
fn old_protocols() {
    let text = with(
        EAP_CLIENT,
        "proto=RSN\n\tpairwise=CCMP\n\tgroup=CCMP",
        "proto=RSN WPA\n\tpairwise=CCMP TKIP\n\tgroup=TKIP WEP104",
    );
    assert_eq!(supplicant(text), ["WPA1 4:1", "TKIP 5:1", "TKIP 6:1"]);
    let text = with(EAP_CLIENT, "proto=RSN", "proto=WPA3");
    assert_eq!(supplicant(text), ["VALUE-MALFORMED(proto) 4:1"]);
}

#[test]
fn open_and_wep() {
    let network = |more: &str| format!("network={{\nkey_mgmt=NONE\n{more}\n}}\n");
    assert_eq!(supplicant(network("")), ["OPEN 2:1"]);
    assert_eq!(supplicant(network("wep_key0=\"abcde\"")), ["WEP 3:1"]);
    assert_eq!(
        supplicant(network("psk=\"correct horse battery staple\"")),
        ["OPEN-DESPITE-SETTINGS 2:1"]
    );
    let text = with(SAE_CLIENT, "\tssid", "\twep_key0=6162636465\n\tssid");
    assert_eq!(supplicant(text), ["WEP-WITH-WPA 2:1"]);
}

#[test]
fn key_management() {
    for (new, expected) in [
        (
            "key_mgmt=OWE",
            &["OWE-UNAUTHENTICATED 3:1", "OWE-FALLBACK 3:1"][..],
        ),
        ("key_mgmt=OWE\n\towe_only=1", &["OWE-UNAUTHENTICATED 3:1"]),
        (
            "key_mgmt=SAE WPA-PSK",
            &["LEGACY-DEFAULT 1:1", "TRANSITION 3:1", "SECRET-MISSING(psk) 3:1"],
        ),
        ("key_mgmt=sae", &["VALUE-MALFORMED(key_mgmt) 3:1"]),
        ("key_mgmt=", &["VALUE-MALFORMED(key_mgmt) 3:1"]),
        ("key_mgmt=WPS", &["VALUE-NOT-JUDGED(key_mgmt) 3:1", "LEGACY-DEFAULT 1:1"]),
    ] {
        assert_eq!(supplicant(with(SAE_CLIENT, "key_mgmt=SAE", new)), expected, "{new}");
    }
    let text = with(SAE_CLIENT, "ieee80211w=2", "ieee80211w=1");
    assert_eq!(supplicant(text), ["MFP-NOT-REQUIRED 5:1"]);
}

#[test]
fn passphrases_and_keys() {
    let key = "f0e1d2c3b4a59687".repeat(4);
    let line = "psk=\"correct horse battery staple\"";
    let rest = ["LEGACY-DEFAULT 1:1", "PSK-ONLY 1:1", "MFP-OFF 1:1"];
    for (new, expected) in [
        (format!("psk={key}"), &[][..]),
        ("psk=\"password\"".into(), &["SECRET-EXAMPLE(psk) 3:1"]),
        ("psk=\"synthetic\"".into(), &["SECRET-WEAK(psk) 3:1"]),
        ("psk=\"seven77\"".into(), &["VALUE-MALFORMED(psk) 3:1"]),
        ("psk=password".into(), &["VALUE-MALFORMED(psk) 3:1"]),
        ("psk=ext:home".into(), &["SECRET-NOT-JUDGED(psk) 3:1"]),
        (
            format!("psk=\"correct horse battery staple\"\n\tpsk={key}"),
            &["SETTING-REPEATED(psk) 4:1"],
        ),
        // As the program `wpa_passphrase` writes it.
        (
            format!("#psk=\"correct horse battery staple\"\n\tpsk={key}"),
            &["PASSPHRASE-IN-COMMENT 3:1"],
        ),
        (
            format!("# psk=\"very secret passphrase\"\n\tpsk={key}"),
            &["PASSPHRASE-IN-COMMENT 3:1", "SECRET-EXAMPLE(psk) 3:1"],
        ),
    ] {
        let mut expected = expected.to_vec();
        expected.extend(rest);
        assert_eq!(supplicant(with(PSK_CLIENT, line, &new)), expected, "{new}");
    }

    // SAE cannot use a computed key.
    let line = "sae_password=\"correct horse battery staple\"";
    let text = with(SAE_CLIENT, line, &format!("psk={key}"));
    assert_eq!(supplicant(text), ["SECRET-MISSING(sae_password) 3:1"]);
    let text = with(SAE_CLIENT, line, "psk=\"correct horse battery staple\"");
    assert_eq!(supplicant(text), NOTHING);
    let text = with(SAE_CLIENT, line, "sae_password=616263");
    assert_eq!(supplicant(text), ["SECRET-NOT-JUDGED(sae_password) 4:1"]);
}

#[test]
fn verification_of_the_server() {
    let ca = "ca_cert=\"/etc/ssl/example-ca.pem\"";
    let name = "domain_match=\"radius.example.org\"";
    for (from, to, expected) in [
        (ca, "#", &["CA-MISSING 8:1"][..]),
        (ca, "ca_cert=NULL", &["CA-MISSING 8:1"]),
        (ca, "ca_cert=/etc/ca", &["VALUE-MALFORMED(ca_cert) 11:1", "CA-MISSING 8:1"]),
        (ca, "ca_path=\"/etc/ssl/certs\"", &[]),
        (name, "#", &["SERVER-NAME-MISSING 11:1"]),
        (name, "domain_match=NULL", &["SERVER-NAME-MISSING 11:1"]),
        (name, "domain_suffix_match=\"example.org\"", &[]),
        // All methods are allowed.
        ("eap=PEAP", "ca_cert=NULL", &["SETTING-REPEATED(ca_cert) 11:1"]),
    ] {
        assert_eq!(supplicant(with(EAP_CLIENT, from, to)), expected, "{to}");
    }
    let both = format!("{ca}\n\t{name}");
    assert_eq!(
        supplicant(with(EAP_CLIENT, &both, "ca_cert=\"hash://server/sha256/00\"")),
        NOTHING
    );
    let without_method = with(EAP_CLIENT, "\teap=PEAP\n", "");
    assert_eq!(
        supplicant(with(&without_method, &both, "#")),
        ["CA-MISSING 1:1"]
    );
}

#[test]
fn login_methods() {
    let both = "ca_cert=\"/etc/ssl/example-ca.pem\"\n\tdomain_match=\"radius.example.org\"";
    let text = with(EAP_CLIENT, both, "#");
    for (new, expected) in [
        ("eap=PWD", &[][..]),
        ("eap=MD5", &["EAP-METHOD-WEAK 8:1"]),
        ("eap=TTLS MSCHAPV2", &["EAP-METHOD-WEAK 8:1", "CA-MISSING 8:1"]),
        ("eap=WSC", &["VALUE-NOT-JUDGED(eap) 8:1"]),
        ("eap=peap", &["VALUE-MALFORMED(eap) 8:1", "CA-MISSING 1:1"]),
    ] {
        assert_eq!(supplicant(with(&text, "eap=PEAP", new)), expected, "{new}");
    }
    // The login decides which default for `key_mgmt` is meant.
    let text = with(&text, "\tkey_mgmt=WPA-EAP\n", "");
    assert_eq!(supplicant(text), ["CA-MISSING 7:1"]);
    let text = with(EAP_CLIENT, "WPA-EAP", "IEEE8021X");
    assert_eq!(supplicant(text), ["DOT1X-WITHOUT-WPA 3:1"]);
}

#[test]
fn blocks() {
    // The contents are not judged, also not as global settings.
    for start in ["network = {", "network {", "Network={", "network=\n{"] {
        let text = with(PSK_CLIENT, "network={", start);
        let found = supplicant(text);
        assert_eq!(found.last().unwrap().split(' ').next(), Some("BLOCK-UNCLEAR"), "{start}");
    }
    assert_eq!(
        supplicant(format!("network={{\nkey_mgmt=NONE\n{SAE_CLIENT}")),
        ["BLOCK-NOT-CLOSED 1:1", "OPEN 2:1"]
    );
    assert_eq!(
        supplicant("network={\nkey_mgmt=NONE\n"),
        ["BLOCK-NOT-CLOSED 1:1", "OPEN 2:1"]
    );
    assert_eq!(
        supplicant(format!("cred={{\nusername=\"user\"\n}}\n{SAE_CLIENT}")),
        ["BLOCK-NOT-JUDGED 1:0"]
    );
    assert_eq!(
        supplicant(format!("blob-base64-ca={{\nQUJD\n}}\n{SAE_CLIENT}")),
        NOTHING
    );
    assert_eq!(supplicant("}\n"), ["LINE-MALFORMED 1:0", "NO-NETWORKS 0:0"]);
    assert_eq!(supplicant(""), ["NO-NETWORKS 0:0"]);
}

#[test]
fn every_network_is_judged_by_itself() {
    assert_eq!(
        supplicant(format!("{SAE_CLIENT}network={{\nkey_mgmt=NONE\n}}\n{SAE_CLIENT}")),
        ["OPEN 8:2"]
    );
}

#[test]
fn global_settings() {
    for (line, expected) in [
        ("update_config=1", &["UPDATE-CONFIG 1:0"][..]),
        ("update_config=0", &[]),
        ("ctrl_interface=DIR=/run/wpa GROUP=netdev", &["CONTROL-GROUP 1:0"]),
        ("ctrl_interface=DIR=/run/wpa GROUP=root", &[]),
        ("ctrl_interface=udp", &["CONTROL-UDP 1:0"]),
        ("ctrl_interface_group=netdev", &["CONTROL-GROUP 1:0"]),
        ("country=XX", &[]),
        ("country =XX", &["KEY-SPACES 1:0"]),
        ("load_dynamic_eap=/lib/example.so", &["SETTING-NOT-JUDGED 1:0"]),
        ("psk=\"password\"", &["KEY-UNKNOWN 1:0"]),
        ("pmf=1\npmf=2", &["SETTING-REPEATED(pmf) 2:0"]),
    ] {
        assert_eq!(supplicant(format!("{line}\n{SAE_CLIENT}")), expected, "{line}");
    }
}

#[test]
fn settings_of_a_network() {
    for (line, expected) in [
        ("scan_ssid=1", &[][..]),
        ("phase2=\"auth=MSCHAPV2\"", &["SETTING-NOT-JUDGED 2:1"]),
        ("made_up=1", &["KEY-UNKNOWN 2:1"]),
        ("wpa_passphrase=x", &["KEY-UNKNOWN 2:1"]),
        ("scan_ssid = 1", &["KEY-SPACES 2:1"]),
        ("scan_ssid", &["LINE-MALFORMED 2:1"]),
        ("mode=2", &["NOT-STATION 2:1"]),
        ("mode=6", &["VALUE-MALFORMED(mode) 2:1"]),
    ] {
        let text = with(SAE_CLIENT, "\tssid", &format!("\t{line}\n\tssid"));
        assert_eq!(supplicant(text), expected, "{line}");
    }
}

#[test]
fn encodings_and_long_lines() {
    assert_eq!(supplicant(format!("\u{FEFF}{SAE_CLIENT}")), ["BYTE-ORDER-MARK 1:0"]);
    assert_eq!(supplicant(b"\xFE\xFF\0n"), ["UTF16 0:0"]);
    // The part of the line that is not read contains the closing quote.
    let long = format!("sae_password=\"{}\"", "synthetic ".repeat(200));
    let text = with(SAE_CLIENT, "sae_password=\"correct horse battery staple\"", &long);
    assert_eq!(
        supplicant(text),
        ["LINE-TOO-LONG 4:1", "VALUE-MALFORMED(sae_password) 4:1"]
    );
    // Comments may be as long as they like.
    assert_eq!(supplicant(format!("#{}\n{SAE_CLIENT}", "x".repeat(5000))), NOTHING);
}
