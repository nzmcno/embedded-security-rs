//! Properties over arbitrary input.

mod common;

use common::{found, peer_key, INTERFACE, PEER, PRESHARED_KEY, PRIVATE_KEY};
use embedded_sec_wireguard_config_audit::{
    audit_settings, audit_text, Consumer, FindingKind, Findings, InterfaceSettings, KeyStatus,
    PeerSettings, Prefix, PublicKey,
};
use proptest::prelude::*;

fn check_text(text: &[u8]) {
    let lines = text.split(|byte| *byte == b'\n').count();
    for consumer in [Consumer::WgQuick, Consumer::Wg] {
        let all: Findings<512> = audit_text::<8, 16, 512>(text, consumer);
        for finding in all.iter() {
            assert!(finding.location.line().unwrap_or(1) as usize <= lines);
            assert!(finding.count >= 1);
            assert!(finding.kind.code().starts_with("WGA-"));
        }
        let few: Findings<2> = audit_text::<8, 16, 2>(text, consumer);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let _ = audit_text::<0, 0, 0>(text, consumer);
        let _ = audit_text::<1, 2, 4>(text, consumer);
    }
}

/// A line that is often valid.
fn line() -> impl Strategy<Value = String> {
    let key = prop::sample::select(vec![
        "PrivateKey",
        "ListenPort",
        "FwMark",
        "Address",
        "DNS",
        "MTU",
        "Table",
        "PostUp",
        "SaveConfig",
        "PublicKey",
        "PresharedKey",
        "AllowedIPs",
        "Endpoint",
        "PersistentKeepalive",
        "allowedips",
        "Other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "", "off", "auto", "true", "0", "25", "51820", "65536", "0.0.0.0/0", "::/0",
            "0.0.0.0/0, ::/0", "10.0.0.1/24", "10.0.0.0/24", "10.0.0.1", "10.0.0.1:51820",
            "[2001:db8::1]:51820", "vpn.example.com:51820", "example.com", ",", "/",
        ])
        .prop_map(String::from),
        (0..3usize).prop_map(peer_key),
        any::<String>(),
    ];
    prop_oneof![
        1 => Just(String::from("[Interface]")),
        2 => Just(String::from("[Peer]")),
        8 => (key, value).prop_map(|(key, value)| format!("{key} = {value}")),
        1 => any::<String>(),
    ]
}

/// A well-formed key.
fn key_text() -> impl Strategy<Value = String> {
    // The value of the last digit is a multiple of 4.
    "[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]="
}

/// A prefix within 192.0.2.0/29, as (last byte of the first address, length).
fn small_prefix() -> impl Strategy<Value = (u8, u8)> {
    (0..8u8, 29..=32u8).prop_map(|(address, len)| (address & (0xFFu8 << (32 - len)), len))
}

fn addresses((first, len): (u8, u8)) -> std::ops::Range<u8> {
    first..first + (1 << (32 - len))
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

    /// The secrets influence nothing but their status.
    #[test]
    fn output_does_not_depend_on_the_secrets(private in key_text(), preshared in key_text()) {
        prop_assume!(KeyStatus::from_base64(private.as_bytes()) == KeyStatus::Set);
        prop_assume!(KeyStatus::from_base64(preshared.as_bytes()) == KeyStatus::Set);
        let text = format!("{INTERFACE}{PEER}PresharedKey = {preshared}\n")
            .replace(PRIVATE_KEY, &private);
        let findings = audit_text::<2, 2, 8>(text.as_bytes(), Consumer::WgQuick);
        prop_assert_eq!(found(&findings), Vec::<String>::new());

        // The same with something to report.
        let reference = format!("{INTERFACE}{PEER}PresharedKey = {PRESHARED_KEY}\nMTU = 1\n");
        let changed = reference
            .replace(PRESHARED_KEY, &preshared)
            .replace(PRIVATE_KEY, &private);
        let reference = audit_text::<2, 2, 8>(reference.as_bytes(), Consumer::Wg);
        let changed = audit_text::<2, 2, 8>(changed.as_bytes(), Consumer::Wg);
        prop_assert_eq!(reference, changed);
    }

    /// Compares the precedence of prefixes with a search over all addresses.
    #[test]
    fn precedence_matches_a_search(
        lists in prop::collection::vec(prop::collection::vec(small_prefix(), 0..5), 1..5),
    ) {
        // All entries in the order of the configuration: peer, position, prefix.
        let mut entries = Vec::new();
        for (peer, list) in lists.iter().enumerate() {
            for (position, prefix) in list.iter().enumerate() {
                entries.push((peer, position, *prefix));
            }
        }

        let mut expected = Vec::new();
        for (index, &(peer, position, prefix)) in entries.iter().enumerate() {
            let is_kept = |index: usize| {
                let (_, _, prefix) = entries[index];
                entries[index + 1..].iter().all(|later| later.2 != prefix)
            };
            let kind = if !is_kept(index) {
                let last = entries.iter().rfind(|other| other.2 == prefix).unwrap();
                if last.0 == peer {
                    FindingKind::PrefixRepeated
                } else {
                    FindingKind::PrefixTaken
                }
            } else {
                // Addresses that a longer prefix of another peer gets.
                let lost: Vec<bool> = addresses(prefix)
                    .map(|address| {
                        entries.iter().enumerate().any(|(other, &(owner, _, inner))| {
                            is_kept(other)
                                && owner != peer
                                && inner.1 > prefix.1
                                && addresses(inner).contains(&address)
                        })
                    })
                    .collect();
                if lost.iter().all(|lost| *lost) {
                    FindingKind::PrefixShadowed
                } else if lost.contains(&true) {
                    FindingKind::PrefixSplit
                } else {
                    continue;
                }
            };
            expected.push((peer + 1, position + 1, kind));
        }

        let prefixes: Vec<Vec<Prefix>> = lists
            .iter()
            .map(|list| {
                list.iter()
                    .map(|(address, len)| Prefix::new([192, 0, 2, *address].into(), *len).unwrap())
                    .collect()
            })
            .collect();
        let peers: Vec<PeerSettings<'_>> = prefixes
            .iter()
            .enumerate()
            .map(|(number, list)| {
                PeerSettings::new(PublicKey::from_base64(peer_key(number).as_bytes()), list)
            })
            .collect();
        let interface = InterfaceSettings::new(KeyStatus::Set).with_listen_port(51820);
        let findings = audit_settings::<4, 16, 64>(&interface, &peers);
        let mut actual: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let peer = finding.location.peer()? as usize;
                let entry = finding.location.entry()? as usize;
                Some((peer, entry, finding.kind))
            })
            .collect();
        actual.sort_by_key(|(peer, entry, _)| (*peer, *entry));
        prop_assert_eq!(actual, expected);
    }
}
