//! Properties over arbitrary input.

use embedded_sec_hostapd_config_audit::{
    audit_hostapd, audit_wpa_supplicant, FindingKind, Findings,
};
use proptest::prelude::*;

fn check<const N: usize>(all: &Findings<512>, few: &Findings<N>, lines: usize, networks: usize) {
    for finding in all.iter() {
        assert!(finding.location.line().unwrap_or(1) as usize <= lines);
        assert!(finding.location.network().unwrap_or(1) as usize <= networks.max(1));
        assert!(finding.kind.code().starts_with("HCA-"));
    }
    assert_eq!(few.len(), N.min(all.len()));
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fn check_text(text: &[u8]) {
    let lines = || text.split(|byte| *byte == b'\n');
    let count = lines().count();
    // The first one may follow a byte order mark.
    let is_bss = |line: &[u8]| {
        let line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
        line.starts_with(b"bss=")
    };
    let bss = lines().filter(|line| is_bss(line)).count();
    // Long lines, in which hostapd could find another `bss=`, do not occur here.
    check(&audit_hostapd(text), &audit_hostapd::<2>(text), count, 1 + bss);
    check(&audit_hostapd(text), &audit_hostapd::<0>(text), count, 1 + bss);
    let all = audit_wpa_supplicant(text);
    check(&all, &audit_wpa_supplicant::<2>(text), count, count);
    check(&all, &audit_wpa_supplicant::<0>(text), count, count);
}

/// A line that is often valid in one of the two files.
fn line() -> impl Strategy<Value = String> {
    let key = prop::sample::select(vec![
        "bss",
        "wpa",
        "wpa_key_mgmt",
        "wpa_passphrase",
        "wpa_psk",
        "rsn_pairwise",
        "ieee80211w",
        "ieee8021x",
        "wps_state",
        "ap_pin",
        "op_class",
        "driver",
        "wep_key0",
        "key_mgmt",
        "proto",
        "pairwise",
        "psk",
        "sae_password",
        "eap",
        "ca_cert",
        "domain_match",
        "pmf",
        "ocv",
        "made_up",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "",
            "0",
            "1",
            "2",
            "131",
            "wired",
            "NULL",
            "NONE",
            "SAE",
            "OWE",
            "WPA-PSK SAE",
            "WPA-EAP",
            "CCMP",
            "TKIP",
            "RSN",
            "PEAP",
            "\"password\"",
            "\"synthetic example text\"",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    prop_oneof![
        2 => Just(String::from("network={")),
        2 => Just(String::from("}")),
        1 => Just(String::from("cred={")),
        1 => Just(String::from("network = {")),
        12 => (key, value).prop_map(|(key, value)| format!("{key}={value}")),
        1 => any::<String>(),
    ]
}

/// A passphrase without remarks: 20 characters, 5 of them different, no example.
fn passphrase() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 ]{15}VWXYZ"
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(text in prop::collection::vec(any::<u8>(), 0..600)) {
        check_text(&text);
    }

    #[test]
    fn arbitrary_lines_never_panic(lines in prop::collection::vec(line(), 0..40)) {
        check_text(lines.join("\n").as_bytes());
    }

    /// Passphrases to which no rule applies give the same findings.
    #[test]
    fn output_does_not_depend_on_the_passphrase(one in passphrase(), other in passphrase()) {
        let access_point = |secret: &str| {
            let text = format!(
                "wpa=2\nwpa_passphrase={secret}\nauth_server_shared_secret={secret}\n"
            );
            audit_hostapd::<16>(text.as_bytes())
        };
        let findings = access_point(&one);
        prop_assert!(findings.iter().all(|finding| finding.kind.field().is_none()));
        prop_assert_eq!(findings, access_point(&other));

        let client = |secret: &str| {
            let text = format!("network={{\n#psk=\"{secret}\"\npsk=\"{secret}\"\n}}\n");
            audit_wpa_supplicant::<16>(text.as_bytes())
        };
        let findings = client(&one);
        prop_assert_eq!(findings.contains(FindingKind::PassphraseInComment), Some(true));
        prop_assert_eq!(findings, client(&other));
    }

    /// Without `wpa`, no other setting makes a network safe.
    #[test]
    fn no_wpa_is_always_high(lines in prop::collection::vec(line(), 0..20)) {
        let text: String = lines
            .iter()
            .map(|line| line.replace(['\n', '\r'], " "))
            .filter(|line| !line.starts_with("wpa=") && !line.starts_with("driver="))
            .map(|line| line + "\n")
            .collect();
        prop_assume!(!text.contains('\0'));
        let findings = audit_hostapd::<512>(text.as_bytes());
        let is_reported = [
            FindingKind::Open,
            FindingKind::OpenDespiteSettings,
            FindingKind::Wep,
            FindingKind::Dot1xWithoutWpa,
        ]
        .into_iter()
        .any(|kind| findings.contains(kind) == Some(true));
        prop_assert!(is_reported);
    }
}
