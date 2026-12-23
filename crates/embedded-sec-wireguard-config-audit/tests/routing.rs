//! Conflicts between peers, default routes, capacity.

mod common;

use common::{audit, found, peer, peer_key, ENDPOINT, INTERFACE, PEER};
use embedded_sec_wireguard_config_audit::{
    audit_settings, audit_text, Consumer, FindingKind, InterfaceSettings, KeyStatus, PeerSettings,
    Prefix, PublicKey, Severity,
};

/// One peer for each list, all with an endpoint. The first starts in line 5 with
/// `AllowedIPs` in line 7, the second starts in line 10, and so on.
fn with_peers(lists: &[&str]) -> String {
    let mut text = String::from(INTERFACE);
    for (index, list) in lists.iter().enumerate() {
        text += &peer(index + 1, list, ENDPOINT);
    }
    text
}

fn check(cases: &[(&[&str], &[&str])]) {
    for (lists, expected) in cases {
        assert_eq!(found(&audit(&with_peers(lists))), *expected, "{lists:?}");
    }
}

#[test]
fn conflicts_between_two_peers() {
    check(&[
        (&["10.0.0.0/24", "10.0.1.0/24"], &[]),
        // Identical: the later peer wins.
        (
            &["10.0.0.0/24", "10.0.0.0/24"],
            &["medium WGA-PREFIX-TAKEN 7"],
        ),
        // Identical after clearing the host bits.
        (
            &["10.0.0.2/24", "10.0.0.3/24"],
            &[
                "low WGA-PREFIX-HOST-BITS 7",
                "low WGA-PREFIX-HOST-BITS 12",
                "medium WGA-PREFIX-TAKEN 7",
            ],
        ),
        // More specific: wins in either order.
        (
            &["10.0.0.0/24", "10.0.0.5/32"],
            &["info WGA-PREFIX-SPLIT 7"],
        ),
        (
            &["10.0.0.5/32", "10.0.0.0/24"],
            &["info WGA-PREFIX-SPLIT 12"],
        ),
        // Nothing is left of the first one.
        (
            &["10.0.0.0/24", "10.0.0.128/25, 10.0.0.0/25"],
            &["medium WGA-PREFIX-SHADOWED 7"],
        ),
        (
            &["fd00::/64", "fd00::/65, fd00:0:0:0:8000::/65"],
            &["medium WGA-PREFIX-SHADOWED 7"],
        ),
        // The same bits in the other IP version are no conflict.
        (&["10.0.0.0/8", "a00::/8"], &[]),
    ]);
}

#[test]
fn a_prefix_that_changes_hands_twice() {
    // The first peer gets it back, so only the second loses it.
    let key = peer_key(1);
    let text = with_peers(&["10.0.0.0/24", "10.0.0.0/24"])
        + &format!("[Peer]\nPublicKey = {key}\nAllowedIPs = 10.0.0.0/24\n{ENDPOINT}");
    assert_eq!(
        found(&audit(&text)),
        [
            "medium WGA-PEER-REPEATED 15",
            "info WGA-PREFIX-REPEATED 7",
            "medium WGA-PREFIX-TAKEN 12"
        ]
    );
}

#[test]
fn findings_name_both_places() {
    let findings = audit(&with_peers(&["10.9.0.0/16, 10.0.0.0/24", "10.0.0.0/24"]));
    let taken = findings.iter().next().unwrap();
    assert_eq!(taken.kind, FindingKind::PrefixTaken);
    let place = taken.location;
    assert_eq!(
        (place.line(), place.peer(), place.entry()),
        (Some(7), Some(1), Some(2))
    );
    let winner = taken.related.unwrap();
    assert_eq!(
        (winner.line(), winner.peer(), winner.entry()),
        (Some(12), Some(2), Some(1))
    );
}

#[test]
fn repeated_peer() {
    let text = format!("{INTERFACE}{PEER}{}", PEER.replace("0.2", "0.3"));
    let findings = audit(&text);
    assert_eq!(found(&findings), ["medium WGA-PEER-REPEATED 8"]);
    let first = findings.iter().next().unwrap().related.unwrap();
    assert_eq!(first.line(), Some(5));
}

#[test]
fn default_routes() {
    check(&[
        (&["0.0.0.0/0, ::/0"], &[]),
        (&["0.0.0.0/0, 2000::/3"], &[]),
        (&["0.0.0.0/0"], &["medium WGA-BYPASS 7"]),
        (&["::/0"], &["medium WGA-BYPASS 7"]),
        (
            &["0.0.0.0/0, ::/0", "0.0.0.0/0, ::/0"],
            &["medium WGA-DEFAULT-TAKEN 7", "medium WGA-DEFAULT-TAKEN 7"],
        ),
        // Two halves are a default route, too. 128.0.0.0/1 contains the
        // endpoint 198.51.100.2 of both peers.
        (
            &["0.0.0.0/1, 128.0.0.0/1"],
            &["medium WGA-ENDPOINT-IN-TUNNEL 5", "medium WGA-BYPASS 7"],
        ),
        (
            &["0.0.0.0/0, ::/0", "0.0.0.0/1, 128.0.0.0/1"],
            &[
                "medium WGA-PREFIX-SHADOWED 7",
                "medium WGA-ENDPOINT-IN-TUNNEL 5",
                "medium WGA-ENDPOINT-IN-TUNNEL 10",
            ],
        ),
        // 0.0.0.0/1 and 128.0.0.0/2 without 10.0.0.0/8.
        (
            &["0.0.0.0/5, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, \
               32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/2"],
            &["medium WGA-BYPASS 7"],
        ),
    ]);
}

#[test]
fn bypass_names_the_missing_version() {
    for (list, missing) in [("0.0.0.0/0", "IPv6"), ("::/0", "IPv4")] {
        let findings = audit(&with_peers(&[list]));
        let message = findings.iter().next().unwrap().kind.to_string();
        assert!(message.starts_with(missing), "{message}");
    }
}

#[test]
fn an_unreadable_prefix_prevents_claims_about_absence() {
    // The second entry has the letter O instead of a zero.
    let findings = audit(&with_peers(&["0.0.0.0/0, ::/O"]));
    assert_eq!(found(&findings), ["medium WGA-VALUE-MALFORMED 7"]);
}

#[test]
fn routing_findings_are_info_when_wg_quick_sets_no_routes() {
    let text = with_peers(&["0.0.0.0/0"]);
    for table in ["off", "1234"] {
        let text = text.replacen("ListenPort", &format!("Table = {table}\nListenPort"), 1);
        assert_eq!(found(&audit(&text)), ["info WGA-BYPASS 8"]);
    }
    let text = text.replace("Address = 10.0.0.1/24", "");
    let findings = audit_text::<4, 4, 4>(text.as_bytes(), Consumer::Wg);
    assert_eq!(found(&findings), ["info WGA-BYPASS 7"]);
}

#[test]
fn peers_without_endpoint_or_prefixes() {
    let with = |lines: &str| {
        let key = peer_key(1);
        found(&audit(&format!(
            "{INTERFACE}[Peer]\nPublicKey = {key}\n{lines}"
        )))
    };
    assert_eq!(with(""), ["medium WGA-PEER-UNREACHABLE 5"]);
    assert_eq!(with(ENDPOINT), ["low WGA-PEER-NO-PREFIX 5"]);
    assert_eq!(
        with("AllowedIPs = 0.0.0.0/0, ::/0\n"),
        ["medium WGA-DEFAULT-NO-ENDPOINT 5"]
    );
    // An unreadable value is not a missing one.
    assert_eq!(
        with("AllowedIPs = x\n"),
        ["medium WGA-VALUE-MALFORMED 7"]
    );
}

#[test]
fn endpoint_inside_the_tunnel() {
    let inside = "Endpoint = 10.0.0.9:51820\nPersistentKeepalive = 25\n";
    let text = format!("{INTERFACE}{}", peer(1, "10.0.0.0/24", inside));
    let findings = audit(&text);
    assert_eq!(found(&findings), ["medium WGA-ENDPOINT-IN-TUNNEL 5"]);
    let around = findings.iter().next().unwrap().related.unwrap();
    assert_eq!(around.line(), Some(7));
    // wg-quick handles /0 itself.
    let text = format!("{INTERFACE}{}", peer(1, "0.0.0.0/0, ::/0", inside));
    assert!(audit(&text).is_empty());
}

#[test]
fn too_many_peers_and_prefixes() {
    let text = with_peers(&["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]);
    let exact = audit_text::<3, 3, 8>(text.as_bytes(), Consumer::WgQuick);
    assert!(exact.is_empty());

    let findings = audit_text::<1, 3, 8>(text.as_bytes(), Consumer::WgQuick);
    assert_eq!(found(&findings), ["high WGA-TOO-MANY-PEERS 10"]);
    assert_eq!(findings.iter().next().unwrap().count, 2);

    let findings = audit_text::<3, 2, 8>(text.as_bytes(), Consumer::WgQuick);
    assert_eq!(found(&findings), ["high WGA-TOO-MANY-PREFIXES 17"]);

    // Lines beyond the capacity are still checked on their own.
    let text = text.replace(&peer_key(3), "SYNTHETIC");
    let findings = audit_text::<0, 0, 8>(text.as_bytes(), Consumer::WgQuick);
    assert_eq!(
        found(&findings),
        ["high WGA-VALUE-MALFORMED 16", "high WGA-TOO-MANY-PEERS 5"]
    );

    // A full list of findings keeps the count and the severity.
    let findings = audit_text::<0, 0, 0>(text.as_bytes(), Consumer::WgQuick);
    assert_eq!((findings.len(), findings.dropped()), (0, 2));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}

#[test]
fn typed_settings() {
    let key = |number| PublicKey::from_base64(peer_key(number).as_bytes());
    let network = Prefix::new([10, 0, 0, 0].into(), 24).unwrap();
    let everything = Prefix::new([0, 0, 0, 0].into(), 0).unwrap();
    let interface = InterfaceSettings::new(KeyStatus::Set).with_mtu(500);

    let (first, second) = ([network], [network, everything]);
    let peers = [
        PeerSettings::new(key(1), &first).with_endpoint("vpn.example.com", 51820),
        PeerSettings::new(key(2), &second)
            .with_endpoint("198.51.100.2", 0)
            .with_preshared_key(KeyStatus::AllZero)
            .with_keepalive(25),
        PeerSettings::new(PublicKey::MISSING, &[]),
    ];
    let findings = audit_settings::<4, 4, 16>(&interface, &peers);
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert_eq!(
        lines,
        [
            "[medium] WGA-VALUE-RANGE: configuration: value of MTU is out of range",
            "[medium] WGA-PSK-ZERO: peer 2: preshared key is all zero and adds nothing",
            "[medium] WGA-VALUE-RANGE: peer 2: value of Endpoint is out of range",
            "[high] WGA-PUBLIC-KEY-MISSING: peer 3: public key is missing",
            "[medium] WGA-PEER-UNREACHABLE: peer 3: peer has neither Endpoint nor AllowedIPs",
            "[medium] WGA-PORT-RANDOM: peer 3: peer must connect here, but the port is random",
            "[medium] WGA-PREFIX-TAKEN: peer 1, entry 1: a later peer takes the same prefix \
             (see peer 2, entry 1)",
            "[info] WGA-BYPASS: peer 2, entry 2: IPv6 traffic bypasses the tunnel",
            "[info] WGA-ENDPOINT-NAME: peer 1: endpoint is a host name, address not checked",
            "[info] WGA-KEEPALIVE-OFF: peer 1: peer with endpoint has no keepalive",
        ]
    );

    let missing = InterfaceSettings::new(KeyStatus::from_base64(b"")).with_listen_port(51820);
    let findings = audit_settings::<4, 4, 4>(&missing, &[]);
    assert_eq!(
        found(&findings),
        ["high WGA-PRIVATE-KEY-MISSING 0", "low WGA-NO-PEERS 0"]
    );
}
