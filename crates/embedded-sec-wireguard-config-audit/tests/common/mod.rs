//! Synthetic configurations. The keys are visibly artificial words.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_wireguard_config_audit::{audit_text, Consumer, Findings};

pub const PRIVATE_KEY: &str = "PRIVATE+PRIVATE+PRIVATE+PRIVATE+PRIVATE+KEY=";
pub const PRESHARED_KEY: &str = "PRESHARED+PRESHARED+PRESHARED+PRESHARED+KEY=";
pub const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// The counting pattern 00 01 02 ... 0F F0 E1 D2 ... 1E 0F, printed in the
/// documentation of `defguard_wireguard_rs` 0.12.7.
pub const PUBLISHED_KEY: &str = "AAECAwQFBgcICQoLDA0OD/Dh0sO0pZaHeGlaSzwtHg8=";

/// Lines 1 to 4.
pub const INTERFACE: &str = "[Interface]
Address = 10.0.0.1/24
ListenPort = 51820
PrivateKey = PRIVATE+PRIVATE+PRIVATE+PRIVATE+PRIVATE+KEY=
";
/// Three lines. Without findings after [`INTERFACE`].
pub const PEER: &str = "[Peer]
PublicKey = PEER0001PEER0001PEER0001PEER0001PEER0001KEY=
AllowedIPs = 10.0.0.2/32
";
/// Two lines.
pub const ENDPOINT: &str = "Endpoint = 198.51.100.2:51820
PersistentKeepalive = 25
";

/// A key for each number below 10000.
pub fn peer_key(number: usize) -> String {
    format!("{}KEY=", format!("PEER{number:04}").repeat(5))
}

/// Three lines, then `more`.
pub fn peer(number: usize, allowed_ips: &str, more: &str) -> String {
    let key = peer_key(number);
    format!("[Peer]\nPublicKey = {key}\nAllowedIPs = {allowed_ips}\n{more}")
}

/// Audits a text for wg-quick with ample capacity.
pub fn audit(text: &str) -> Findings<64> {
    let findings = audit_text::<32, 64, 64>(text.as_bytes(), Consumer::WgQuick);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// Severity, code and line of each finding, line 0 if there is none.
pub fn found<const N: usize>(findings: &Findings<N>) -> Vec<String> {
    findings
        .iter()
        .map(|finding| {
            let line = finding.location.line().unwrap_or(0);
            format!("{} {} {line}", finding.severity, finding.kind.code())
        })
        .collect()
}
