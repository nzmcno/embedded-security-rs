//! Synthetic configurations. No name or secret belongs to a real network.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_hostapd_config_audit::{audit_hostapd, audit_wpa_supplicant, Findings};

/// WPA3 only, 8 lines, no findings.
pub const SAE_AP: &str = "interface=wlan0
ssid=example
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_password=correct horse battery staple
ap_isolate=1
";

/// WPA2 with a passphrase and without a cipher, 5 lines.
pub const PSK_AP: &str = "ssid=example
wpa=2
wpa_passphrase=correct horse battery staple
ap_isolate=1
ieee80211w=1
";

/// WPA2 with 802.1X, 9 lines, no findings.
pub const EAP_AP: &str = "ssid=example
ieee8021x=1
wpa=2
wpa_key_mgmt=WPA-EAP
rsn_pairwise=CCMP
ieee80211w=2
ap_isolate=1
auth_server_addr=192.0.2.1
auth_server_shared_secret=long synthetic radius secret
";

/// WPA3 only, 6 lines, no findings.
pub const SAE_CLIENT: &str = "network={
\tssid=\"example\"
\tkey_mgmt=SAE
\tsae_password=\"correct horse battery staple\"
\tieee80211w=2
}
";

/// A passphrase and nothing else, 4 lines.
pub const PSK_CLIENT: &str = "network={
\tssid=\"example\"
\tpsk=\"correct horse battery staple\"
}
";

/// Login with 802.1X, 15 lines, no findings.
pub const EAP_CLIENT: &str = "network={
\tssid=\"example\"
\tkey_mgmt=WPA-EAP
\tproto=RSN
\tpairwise=CCMP
\tgroup=CCMP
\tieee80211w=2
\teap=PEAP
\tidentity=\"user\"
\tpassword=\"synthetic password\"
\tca_cert=\"/etc/ssl/example-ca.pem\"
\tdomain_match=\"radius.example.org\"
\tphase2=\"auth=MSCHAPV2\"
\tanonymous_identity=\"anonymous\"
}
";

/// Code without its prefix, setting, line and network of each finding. 0 stands
/// for a missing number.
pub fn found<const N: usize>(findings: &Findings<N>) -> Vec<String> {
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("HCA-");
            let field = finding
                .kind
                .field()
                .map_or(String::new(), |field| format!("({field})"));
            let line = finding.location.line().unwrap_or(0);
            let network = finding.location.network().unwrap_or(0);
            format!("{code}{field} {line}:{network}")
        })
        .collect()
}

pub fn hostapd(text: impl AsRef<[u8]>) -> Vec<String> {
    found(&audit_hostapd::<64>(text.as_ref()))
}

pub fn supplicant(text: impl AsRef<[u8]>) -> Vec<String> {
    found(&audit_wpa_supplicant::<64>(text.as_ref()))
}

/// Replaces a part that must be there exactly once.
pub fn with(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from:?}");
    text.replace(from, to)
}
