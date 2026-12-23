//! Lines, sections, keys and values, each alone in a clean configuration.

mod common;

use common::{
    audit, found, peer_key, ENDPOINT, INTERFACE, PEER, PRESHARED_KEY, PRIVATE_KEY, PUBLISHED_KEY,
    ZERO_KEY,
};
use embedded_sec_wireguard_config_audit::{audit_text, Consumer, Field, FindingKind};

/// Findings with extra lines after the interface settings, from line 5.
fn in_interface(lines: &str) -> Vec<String> {
    found(&audit(&format!("{INTERFACE}{lines}\n{PEER}")))
}

/// Findings with extra lines after the settings of peer 1, from line 8. The peer
/// starts in line 5.
fn in_peer(lines: &str) -> Vec<String> {
    found(&audit(&format!("{INTERFACE}{PEER}{lines}\n")))
}

fn check(read: fn(&str) -> Vec<String>, cases: &[(&str, &[&str])]) {
    for (lines, expected) in cases {
        assert_eq!(read(lines), *expected, "{lines:?}");
    }
}

#[test]
fn the_base_is_clean() {
    check(in_interface, &[("", &[])]);
    check(in_peer, &[("", &[])]);
}

#[test]
fn whitespace_and_comments() {
    check(
        in_interface,
        &[
            ("  \t ", &[]),
            ("# a comment = [Peer]", &[]),
            ("#PostUp = a", &[]),
            ("MTU=1420", &[]),
            ("  MTU\t=  1420  # note", &[]),
            ("MTU = 1420\r", &[]),
            ("# note\rPostUp = a", &["medium WGA-MISLEADING-CHAR 5"]),
            ("# \u{202e}note", &["medium WGA-MISLEADING-CHAR 5"]),
            ("MTU # = 1420", &["medium WGA-LINE-MALFORMED 5"]),
        ],
    );
}

#[test]
fn unknown_and_misplaced_lines() {
    check(
        in_interface,
        &[
            ("hello", &["medium WGA-LINE-MALFORMED 5"]),
            ("= 1420", &["medium WGA-LINE-MALFORMED 5"]),
            ("Jc = 4", &["medium WGA-KEY-UNKNOWN 5"]),
            ("Private Key = x", &["medium WGA-KEY-UNKNOWN 5"]),
            ("AllowedIPs = 10.0.0.0/8", &["medium WGA-KEY-SECTION 5"]),
            ("[Server]\nMTU = x", &["medium WGA-SECTION-UNKNOWN 5"]),
            ("[ Peer ]", &["medium WGA-SECTION-UNKNOWN 5"]),
            ("[Peer] x", &["medium WGA-SECTION-UNKNOWN 5"]),
            ("[Interface]\nMTU = 1420", &["medium WGA-SECTION-REPEATED 5"]),
        ],
    );
    check(in_peer, &[("MTU = 1420", &["medium WGA-KEY-SECTION 8"])]);
}

#[test]
fn letter_case_is_reported_once() {
    check(
        in_interface,
        &[
            ("mtu = 1420", &["info WGA-KEY-CASE 5"]),
            ("mtu = 1420\ntable = off", &["info WGA-KEY-CASE 5"]),
            // Values are still read.
            (
                "postup = a",
                &["info WGA-KEY-CASE 5", "info WGA-HOOK 5"],
            ),
        ],
    );
    let lower = INTERFACE.replace("[Interface]", "[INTERFACE]");
    assert_eq!(
        found(&audit(&format!("{lower}{PEER}"))),
        ["info WGA-KEY-CASE 1"]
    );
}

#[test]
fn interface_values() {
    check(
        in_interface,
        &[
            ("MTU = 576", &[]),
            ("MTU = 575", &["medium WGA-VALUE-RANGE 5"]),
            ("MTU = 65536", &["medium WGA-VALUE-RANGE 5"]),
            ("MTU = big", &["medium WGA-VALUE-MALFORMED 5"]),
            ("MTU =", &["medium WGA-VALUE-EMPTY 5"]),
            ("MTU = 1280\nAddress = fd00::1/64", &[]),
            (
                "MTU = 1279\nAddress = fd00::1/64",
                &["medium WGA-MTU-IPV6 5"],
            ),
            ("FwMark = off", &[]),
            ("FwMark = 0xca6c", &[]),
            ("FwMark = 0x100000000", &["medium WGA-VALUE-RANGE 5"]),
            ("FwMark = ca6c", &["medium WGA-VALUE-MALFORMED 5"]),
            ("Table = auto", &[]),
            ("Table = off", &[]),
            ("Table = 1234", &[]),
            ("Table = main", &["low WGA-TABLE-UNCLEAR 5"]),
            ("Table = Off", &["low WGA-TABLE-UNCLEAR 5"]),
            ("SaveConfig = true", &["info WGA-SAVE-CONFIG 5"]),
            ("SaveConfig = false", &[]),
            ("SaveConfig = True", &["low WGA-SAVE-UNCLEAR 5"]),
            ("Address = 10.1.0.1", &[]),
            ("Address = 10.1.0.1/33", &["medium WGA-VALUE-RANGE 5"]),
            ("Address = example", &["medium WGA-VALUE-MALFORMED 5"]),
            ("DNS = 10.0.0.1, example.com", &[]),
            ("DNS = example.com\nDNS = 10.0.0.1", &[]),
            ("DNS = example.com", &["low WGA-DNS-NO-SERVER 5"]),
            ("DNS = 10.0.0.256", &["medium WGA-DNS-NOT-ADDRESS 5"]),
            ("DNS = 10.0.0.1/32", &["medium WGA-VALUE-MALFORMED 5"]),
            ("DNS = 10.0.0.1,,10.0.0.2", &["medium WGA-LIST-GAP 5"]),
            ("DNS = 10.0.0.1,", &["medium WGA-LIST-GAP 5"]),
        ],
    );
}

#[test]
fn hooks() {
    check(
        in_interface,
        &[
            ("PreUp = a", &["info WGA-HOOK 5"]),
            (
                "PostUp = a\nPreDown = b\nPostUp = c",
                &["info WGA-HOOK 5", "info WGA-HOOK 6"],
            ),
            (
                "PostUp = a # b",
                &["low WGA-HOOK-HASH 5", "info WGA-HOOK 5"],
            ),
        ],
    );
    let findings = audit(&format!("{INTERFACE}PostUp = a\nPostUp = b\n{PEER}"));
    let hook = findings.iter().next().unwrap();
    assert_eq!(hook.kind, FindingKind::Hook(Field::PostUp));
    assert_eq!(hook.count, 2);
}

#[test]
fn listen_port() {
    let with = |port: &str| {
        let interface = INTERFACE.replace("51820", port);
        found(&audit(&format!("{interface}{PEER}")))
    };
    assert_eq!(with("1"), [""; 0]);
    assert_eq!(with("65535"), [""; 0]);
    // The peer in line 5 has no endpoint.
    assert_eq!(with("0"), ["medium WGA-PORT-RANDOM 5"]);
    assert_eq!(with("65536"), ["medium WGA-VALUE-RANGE 3"]);
    assert_eq!(with("-1"), ["medium WGA-VALUE-MALFORMED 3"]);
    assert_eq!(with(""), ["medium WGA-VALUE-EMPTY 3"]);
}

#[test]
fn peer_values() {
    check(
        in_peer,
        &[
            ("PersistentKeepalive = off", &[]),
            ("PersistentKeepalive = 65535", &[]),
            (
                "PersistentKeepalive = 65536",
                &["medium WGA-VALUE-RANGE 8"],
            ),
            (
                "PersistentKeepalive = Off",
                &["medium WGA-VALUE-MALFORMED 8"],
            ),
            ("AllowedIPs = 10.0.0.9/32, fd00::9/128", &[]),
            ("AllowedIPs = 10.0.0.9", &["low WGA-PREFIX-NO-LENGTH 8"]),
            ("AllowedIPs = 10.0.0.9/24", &["low WGA-PREFIX-HOST-BITS 8"]),
            ("AllowedIPs = 10.0.0.0/33", &["medium WGA-VALUE-RANGE 8"]),
            (
                "AllowedIPs = +10.0.0.9/32",
                &["medium WGA-VALUE-MALFORMED 8"],
            ),
            (
                "AllowedIPs = 10.0.0.8/32 10.0.0.9/32",
                &["medium WGA-VALUE-MALFORMED 8"],
            ),
            ("AllowedIPs =", &["low WGA-VALUE-EMPTY 8"]),
            // The entry in line 7 is repeated here.
            ("AllowedIPs = 10.0.0.2/32", &["info WGA-PREFIX-REPEATED 7"]),
        ],
    );
}

#[test]
fn endpoints() {
    check(
        in_peer,
        &[
            ("Endpoint = 198.51.100.2:51820\nPersistentKeepalive = 25", &[]),
            (
                "Endpoint = [2001:db8::2]:51820\nPersistentKeepalive = 25",
                &[],
            ),
            (
                "Endpoint = vpn.example.com:51820\nPersistentKeepalive = 25",
                &["info WGA-ENDPOINT-NAME 5"],
            ),
            (
                "Endpoint = 198.51.100.2:51820",
                &["info WGA-KEEPALIVE-OFF 5"],
            ),
            (
                "Endpoint = 198.51.100.2:51820\nPersistentKeepalive = 0",
                &["info WGA-KEEPALIVE-OFF 5"],
            ),
            ("Endpoint = 198.51.100.2", &["medium WGA-ENDPOINT-NO-PORT 8"]),
            (
                "Endpoint = 2001:db8::2:51820",
                &["medium WGA-ENDPOINT-IPV6-BARE 8"],
            ),
            ("Endpoint = 0.0.0.0:51820", &["medium WGA-ENDPOINT-UNUSABLE 8"]),
            ("Endpoint = 198.51.100.2:0", &["medium WGA-VALUE-RANGE 8"]),
            (
                "Endpoint = 198.51.100:51820",
                &["medium WGA-VALUE-MALFORMED 8"],
            ),
        ],
    );
}

#[test]
fn preshared_key() {
    let psk = |value: &str| in_peer(&format!("PresharedKey = {value}"));
    assert_eq!(psk(PRESHARED_KEY), [""; 0]);
    assert_eq!(psk(ZERO_KEY), ["medium WGA-PSK-ZERO 8"]);
    assert_eq!(psk(PUBLISHED_KEY), ["medium WGA-PSK-EXAMPLE 8"]);
    assert_eq!(psk("SYNTHETIC"), ["medium WGA-VALUE-MALFORMED 8"]);
}

#[test]
fn private_key() {
    let with = |value: &str| {
        let interface = INTERFACE.replace(PRIVATE_KEY, value);
        found(&audit(&format!("{interface}{PEER}")))
    };
    assert_eq!(with(ZERO_KEY), ["high WGA-PRIVATE-KEY-ZERO 4"]);
    assert_eq!(with(PUBLISHED_KEY), ["high WGA-PRIVATE-KEY-EXAMPLE 4"]);
    // Without "=" a tolerant reader still gets the published key.
    assert_eq!(
        with(PUBLISHED_KEY.trim_end_matches('=')),
        ["high WGA-PRIVATE-KEY-EXAMPLE 4"]
    );
    assert_eq!(with("SYNTHETIC"), ["high WGA-VALUE-MALFORMED 4"]);
    assert_eq!(with(""), ["high WGA-VALUE-EMPTY 4"]);
}

#[test]
fn a_missing_private_key_may_come_from_a_hook() {
    let without = "[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51820\n";
    assert_eq!(
        found(&audit(&format!("{without}{PEER}"))),
        ["high WGA-PRIVATE-KEY-MISSING 1"]
    );
    assert_eq!(
        found(&audit(&format!("{without}PreUp = a\n{PEER}"))),
        ["low WGA-PRIVATE-KEY-MISSING 1", "info WGA-HOOK 4"]
    );
    // A hook that runs when the tunnel ends cannot set it.
    assert_eq!(
        found(&audit(&format!("{without}PostDown = a\n{PEER}"))),
        ["high WGA-PRIVATE-KEY-MISSING 1", "info WGA-HOOK 4"]
    );
}

#[test]
fn public_key() {
    let with = |line: &str| {
        let peer = PEER.replace(&format!("PublicKey = {}", peer_key(1)), line);
        found(&audit(&format!("{INTERFACE}{peer}")))
    };
    assert_eq!(with(""), ["high WGA-PUBLIC-KEY-MISSING 5"]);
    assert_eq!(with("PublicKey ="), ["high WGA-VALUE-EMPTY 6"]);
    assert_eq!(
        with(&format!("PublicKey = {ZERO_KEY}")),
        ["high WGA-PUBLIC-KEY-ZERO 6"]
    );
    assert_eq!(
        with(&format!("PublicKey = {PUBLISHED_KEY}")),
        ["high WGA-PUBLIC-KEY-EXAMPLE 6"]
    );
    assert_eq!(
        with("PublicKey = SYNTHETIC"),
        ["high WGA-VALUE-MALFORMED 6"]
    );
}

#[test]
fn repeated_keys() {
    let key = PRIVATE_KEY;
    // Every value is checked, wherever it stands.
    assert_eq!(
        in_interface(&format!("PrivateKey = {key}")),
        ["medium WGA-KEY-REPEATED 5"]
    );
    assert_eq!(
        in_interface(&format!("PrivateKey = {ZERO_KEY}\nPrivateKey = {key}")),
        [
            "medium WGA-KEY-REPEATED 5",
            "high WGA-PRIVATE-KEY-ZERO 5",
            "medium WGA-KEY-REPEATED 6"
        ]
    );
    // The last value is used for checks between lines.
    assert_eq!(
        in_interface("ListenPort = 0"),
        ["medium WGA-KEY-REPEATED 5", "medium WGA-PORT-RANDOM 6"]
    );
    // Also across two [Interface] sections.
    assert_eq!(
        in_interface("[Interface]\nListenPort = 51821"),
        ["medium WGA-SECTION-REPEATED 5", "medium WGA-KEY-REPEATED 6"]
    );
    // Each peer has its own keys.
    let second = format!("{}{ENDPOINT}", PEER.replace("0001", "0002").replace("0.2", "0.3"));
    assert_eq!(in_peer(&format!("{ENDPOINT}{second}")), [""; 0]);
}

#[test]
fn lines_before_the_first_section() {
    let text = format!("MTU = 1420\nhello\n{INTERFACE}{PEER}");
    assert_eq!(found(&audit(&text)), ["medium WGA-LINE-OUTSIDE 1"]);
}

#[test]
fn encodings() {
    let text = format!("{INTERFACE}{PEER}");
    let marked = format!("\u{feff}{text}");
    assert_eq!(found(&audit(&marked)), ["medium WGA-BYTE-ORDER-MARK 1"]);

    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let findings = audit_text::<8, 8, 8>(&utf16, Consumer::WgQuick);
    assert_eq!(found(&findings), ["high WGA-UTF16 0"]);
    // Without the mark every line has zero bytes.
    let findings = audit_text::<8, 8, 8>(&utf16[2..], Consumer::WgQuick);
    assert!(findings.contains(FindingKind::MisleadingCharacter));

    // Not UTF-8, but the comment does not matter.
    let mut latin1 = Vec::<u8>::from("# caf\u{0}\n");
    latin1[5] = 0xE9;
    latin1.extend_from_slice(text.as_bytes());
    let findings = audit_text::<8, 8, 8>(&latin1, Consumer::WgQuick);
    assert!(findings.is_empty());
}

#[test]
fn windows_line_ends() {
    let text = format!("{INTERFACE}{PEER}").replace('\n', "\r\n");
    assert_eq!(found(&audit(&text)), [""; 0]);
}

#[test]
fn empty_text() {
    assert_eq!(
        found(&audit("")),
        [
            "high WGA-PRIVATE-KEY-MISSING 0",
            "low WGA-ADDRESS-MISSING 0",
            "low WGA-NO-PEERS 0"
        ]
    );
}

#[test]
fn keys_that_wg_does_not_know() {
    let text = format!("{INTERFACE}{PEER}");
    let findings = audit_text::<8, 8, 8>(text.as_bytes(), Consumer::Wg);
    assert_eq!(found(&findings), ["medium WGA-KEY-QUICK-ONLY 2"]);
    // For `wg`, a missing address is normal.
    let text = text.replace("Address = 10.0.0.1/24\n", "");
    let findings = audit_text::<8, 8, 8>(text.as_bytes(), Consumer::Wg);
    assert!(findings.is_empty());
    assert_eq!(found(&audit(&text)), ["low WGA-ADDRESS-MISSING 1"]);
}

#[test]
fn wg_runs_no_hook_that_could_set_the_private_key() {
    let text = format!("[Interface]\nListenPort = 51820\nPreUp = a\n{PEER}");
    let findings = audit_text::<8, 8, 8>(text.as_bytes(), Consumer::Wg);
    assert_eq!(
        found(&findings),
        ["medium WGA-KEY-QUICK-ONLY 3", "high WGA-PRIVATE-KEY-MISSING 1"]
    );
}

#[test]
fn peers_without_an_interface_section() {
    let audit_wg = |text: &str| found(&audit_text::<8, 8, 8>(text.as_bytes(), Consumer::Wg));
    // A file for `wg addconf`. The peer has no endpoint, but the port is unknown,
    // not random.
    assert_eq!(audit_wg(PEER), ["low WGA-INTERFACE-MISSING 0"]);
    // wg-quick needs the section.
    assert_eq!(
        found(&audit(PEER)),
        [
            "high WGA-PRIVATE-KEY-MISSING 0",
            "low WGA-ADDRESS-MISSING 0",
            "medium WGA-PORT-RANDOM 1"
        ]
    );
    // No peers either.
    assert_eq!(
        audit_wg("# nothing\n"),
        ["high WGA-PRIVATE-KEY-MISSING 0", "low WGA-NO-PEERS 0"]
    );
    // Something was meant for the interface, but was not evaluated.
    let key = format!("PrivateKey = {PRIVATE_KEY}\n");
    for (text, first, last) in [
        (
            format!("{key}{PEER}"),
            "medium WGA-LINE-OUTSIDE 1",
            "medium WGA-PORT-RANDOM 2",
        ),
        (
            format!("[Interfaces]\n{key}{PEER}"),
            "medium WGA-SECTION-UNKNOWN 1",
            "medium WGA-PORT-RANDOM 3",
        ),
        (
            format!("{PEER}{key}"),
            "medium WGA-KEY-SECTION 4",
            "medium WGA-PORT-RANDOM 1",
        ),
    ] {
        assert_eq!(
            audit_wg(&text),
            [first, "high WGA-PRIVATE-KEY-MISSING 0", last]
        );
    }
}
