//! No output contains a part of a key, an address or a host name.

mod common;

use common::{peer, peer_key, INTERFACE, PRESHARED_KEY, PRIVATE_KEY, ZERO_KEY};
use embedded_sec_wireguard_config_audit::{
    audit_text, Consumer, Findings, InterfaceSettings, KeyStatus, PeerSettings, Prefix, PublicKey,
};
use std::collections::BTreeSet;

const HOST: &str = "gateway.example.net";
const HOOK: &str = "hook-with-a-password";

fn configuration() -> String {
    let more = format!("PresharedKey = {PRESHARED_KEY}\nEndpoint = {HOST}:51820\n");
    let peer = peer(1, "172.16.99.0/24", &more);
    format!("{INTERFACE}PostUp = {HOOK}\n{peer}")
}

/// Every run of 8 characters of the values that must not appear.
fn forbidden() -> Vec<String> {
    let public_key = peer_key(1);
    let mut runs = Vec::new();
    for value in [PRIVATE_KEY, PRESHARED_KEY, public_key.as_str(), HOST, HOOK, "172.16.99"] {
        // All values are ASCII.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(findings: &Findings<64>) -> String {
    let mut output = format!("{findings:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts and searches the output. Most print the same, so each
/// distinct output is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let mut outputs = BTreeSet::new();
    for text in texts {
        for consumer in [Consumer::WgQuick, Consumer::Wg] {
            outputs.insert(output(&audit_text::<4, 8, 64>(&text, consumer)));
        }
    }
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run.as_str()), "{run:?} in {output:?}");
        }
    }
}

#[test]
fn intact_and_truncated() {
    let text = configuration();
    assert_nothing_leaks((0..=text.len()).map(|end| text.as_bytes()[..end].to_vec()));
}

#[test]
fn damaged() {
    let text = configuration();
    let damaged = (0..text.len()).flat_map(|index| {
        [b'\n', b'=', b'#', b'[', b',', b' ', 0, 0xFF].map(|byte| {
            let mut damaged = text.clone().into_bytes();
            damaged[index] = byte;
            damaged
        })
    });
    assert_nothing_leaks(damaged);
}

#[test]
fn values_under_other_keys() {
    let names = ["PrivateKey", "PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "Secret"];
    let texts = names.iter().flat_map(|from| {
        names.map(|to| {
            let (from, to) = (format!("{from} ="), format!("{to} ="));
            configuration().replace(&from, &to).into_bytes()
        })
    });
    assert_nothing_leaks(texts);
}

#[test]
fn keys_without_their_name() {
    let lines = [
        format!("{PRIVATE_KEY}\n"),
        format!("{}\n", PRIVATE_KEY.trim_end_matches('=')),
        format!("PrivateKey {PRIVATE_KEY}\n"),
        format!("PrivateKey: {PRIVATE_KEY}\n"),
        format!("[{PRIVATE_KEY}]\n"),
        format!("{PRIVATE_KEY} = PrivateKey\n"),
    ];
    let text = configuration();
    // Before the first section, in the interface and in the peer.
    let texts = lines.iter().flat_map(|line| {
        [
            format!("{line}{text}"),
            text.replacen("Address", &format!("{line}Address"), 1),
            format!("{text}{line}"),
        ]
        .map(String::into_bytes)
    });
    assert_nothing_leaks(texts);
}

#[test]
fn settings_hide_what_identifies_the_network() {
    let allowed_ips = [Prefix::new([172, 16, 99, 0].into(), 24).unwrap()];
    let public_key = PublicKey::from_base64(peer_key(1).as_bytes());
    let status = KeyStatus::from_base64(PRESHARED_KEY.as_bytes());
    let peer = PeerSettings::new(public_key, &allowed_ips)
        .with_preshared_key(status)
        .with_endpoint(HOST, 51820)
        .with_keepalive(25);
    assert_eq!(
        format!("{peer:?}"),
        "PeerSettings { public_key: PublicKey { status: Set, .. }, preshared_key: Set, \
         allowed_ips: 1, has_endpoint: true, keepalive: 25 }"
    );
    assert_eq!(format!("{allowed_ips:?}"), "[Prefix(IPv4, /24)]");
    let interface = InterfaceSettings::new(KeyStatus::from_base64(ZERO_KEY.as_bytes()));
    assert_eq!(
        format!("{interface:?}"),
        "InterfaceSettings { private_key: AllZero, listen_port: 0, mtu: None }"
    );
}
