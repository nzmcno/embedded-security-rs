//! No output contains a part of a secret or of the name of a network.

use embedded_sec_hostapd_config_audit::{audit_hostapd, audit_wpa_supplicant, Findings};
use std::collections::BTreeSet;

const SSID: &str = "lynx-ssid-canyon";
const PASSPHRASE: &str = "zebra-quilt-mango-77";
const SAE: &str = "walrus-kettle-onyx-31";
const KEY: &str = "f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687f0e1d2c3b4a59687";
const WEP: &str = "9f8e7d6c5b";
const PIN: &str = "87654325";
const RADIUS: &str = "ferret-anvil-plaza-54";
const LOGIN: &str = "badger-tulip-comet-68";
const IDENTITY: &str = "heron.vesper";

fn access_point() -> String {
    format!(
        "ssid={SSID}
wpa=2
wpa_key_mgmt=WPA-PSK SAE
wpa_passphrase={PASSPHRASE}
sae_password={SAE}|id=x
auth_server_shared_secret={RADIUS}
wps_state=2
ap_pin={PIN}
bss=wlan1
wpa=2
wpa_psk={KEY}
wep_key0={WEP}
"
    )
}

fn client() -> String {
    format!(
        "network={{
 ssid=\"{SSID}\"
 #psk=\"{PASSPHRASE}\"
 psk={KEY}
 sae_password=\"{SAE}\"
 wep_key0={WEP}
}}
network={{
 psk=\"{PASSPHRASE}\"
 identity=\"{IDENTITY}\"
 password=\"{LOGIN}\"
}}
"
    )
}

/// Every run of 8 characters of the values that must not appear.
fn forbidden() -> BTreeSet<&'static str> {
    [SSID, PASSPHRASE, SAE, KEY, WEP, PIN, RADIUS, LOGIN, IDENTITY]
        .into_iter()
        // All values are ASCII.
        .flat_map(|value| (8..=value.len()).map(move |end| &value[end - 8..end]))
        .collect()
}

fn output(findings: &Findings<64>) -> String {
    let mut output = format!("{findings:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts as both files and searches the output. Many print the same, so
/// each distinct output is searched once.
fn assert_nothing_leaks(texts: impl IntoIterator<Item = Vec<u8>>) {
    let mut outputs = BTreeSet::new();
    for text in texts {
        outputs.insert(output(&audit_hostapd(&text)));
        outputs.insert(output(&audit_wpa_supplicant(&text)));
    }
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run), "{run:?} in {output:?}");
        }
    }
}

#[test]
fn intact_and_truncated() {
    for text in [access_point(), client()] {
        assert_nothing_leaks((0..=text.len()).map(|end| text.as_bytes()[..end].to_vec()));
    }
}

#[test]
fn damaged() {
    for text in [access_point(), client()] {
        let damaged = (0..text.len()).flat_map(|index| {
            [b'\n', b'=', b'#', b'"', b' ', b'{', 0, 0xFF].map(|byte| {
                let mut damaged = text.clone().into_bytes();
                damaged[index] = byte;
                damaged
            })
        });
        assert_nothing_leaks(damaged);
    }
}

#[test]
fn secrets_in_wrong_places() {
    let names = ["", "wpa", "bss", "made_up", "ap_pin", "ctrl_interface", "psk", "eap"];
    let texts = forbidden().into_iter().flat_map(|secret| {
        names.map(|name| {
            format!(
                "{name}={secret}\n{secret}={name}\n{secret}\n{name}=\"{secret}\"\n\
                 network={{\n{name}={secret}\n{secret}={name}\n{secret}\n#psk=\"{secret}\n}}\n"
            )
            .into_bytes()
        })
    });
    assert_nothing_leaks(texts);
}
