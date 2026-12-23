//! `/etc/config/firewall`.

mod common;

use common::{list, list_with, run_with};
use embedded_sec_openwrt_config_audit::{ConfigFile, FindingKind, Policy, Severity};

/// Lines 1 to 12: nothing to report except for what is added.
const BASE: &str = "config defaults
option input REJECT
option forward REJECT
config zone
option name lan
list network lan
option input ACCEPT
config zone
option name wan
list network wan
list network wan6
option input REJECT
";

/// Findings for `BASE` with more sections, which start in line 13.
fn with(sections: &str) -> Vec<String> {
    list(ConfigFile::Firewall, &format!("{BASE}{sections}"))
}

/// An accepting rule from `wan`; the given lines start in line 16.
fn rule(lines: &str) -> Vec<String> {
    with(&format!("config rule\noption src wan\noption target ACCEPT\n{lines}\n"))
}

#[test]
fn base_is_quiet() {
    assert!(with("").is_empty());
}

/// The same settings as in the file that firewall4 ships, in other words.
#[test]
fn the_shipped_rules() {
    let text = "
config defaults
    option syn_flood 1
    option input REJECT
    option output ACCEPT
    option forward REJECT
config zone
    option name lan
    list network lan
    option input ACCEPT
    option output ACCEPT
    option forward ACCEPT
config zone
    option name wan
    list network wan
    list network wan6
    option input REJECT
    option output ACCEPT
    option forward DROP
    option masq 1
    option mtu_fix 1
config forwarding
    option src lan
    option dest wan
config rule
    option src wan
    option proto udp
    option dest_port 68
    option target ACCEPT
    option family ipv4
config rule
    option src wan
    option proto icmp
    option icmp_type echo-request
    option family ipv4
    option target ACCEPT
config rule
    option src wan
    option proto igmp
    option family ipv4
    option target ACCEPT
config rule
    option src wan
    option proto udp
    option dest_ip fe80::/10
    option dest_port 546
    option family ipv6
    option target ACCEPT
config rule
    option src wan
    option dest '*'
    option proto icmp
    list icmp_type echo-request
    option limit 1000/sec
    option family ipv6
    option target ACCEPT
config rule
    option src wan
    option dest lan
    option proto esp
    option target ACCEPT
config rule
    option src wan
    option dest lan
    option dest_port 500
    option proto udp
    option target ACCEPT
";
    assert_eq!(
        list(ConfigFile::Firewall, text),
        ["info OWA-FW-OUTPUT-ACCEPT 18"]
    );
}

#[test]
fn outside_zone_policies() {
    let open = BASE.replace("wan6\noption input REJECT", "wan6\noption input ACCEPT");
    assert_eq!(
        list(ConfigFile::Firewall, &open),
        ["high OWA-FW-INPUT-ACCEPT 12"]
    );
    // An abbreviation, and an empty value, which firewall4 reads as accept.
    let open = BASE.replace("wan6\noption input REJECT", "wan6\noption input a");
    assert_eq!(
        list(ConfigFile::Firewall, &open),
        ["high OWA-FW-INPUT-ACCEPT 12"]
    );
    let empty = BASE.replace("wan6\noption input REJECT", "wan6\noption input ''");
    assert_eq!(
        list(ConfigFile::Firewall, &empty),
        ["medium OWA-VALUE-EMPTY 12", "high OWA-FW-INPUT-ACCEPT 12"]
    );
    // Inherited from the defaults.
    let inherited = BASE
        .replace("wan6\noption input REJECT\n", "wan6\n")
        .replace("defaults\noption input REJECT", "defaults\noption input ACCEPT");
    let findings = run_with(ConfigFile::Firewall, &inherited, &Policy::new());
    let zone = findings
        .iter()
        .find(|f| f.kind == FindingKind::OutsideInputAccept)
        .unwrap();
    assert_eq!((zone.line, zone.related), (Some(8), Some(1)));
    assert_eq!(zone.option, Some("input"));
}

#[test]
fn defaults() {
    let open = BASE.replace("forward REJECT", "forward ACCEPT");
    assert_eq!(
        list(ConfigFile::Firewall, &open),
        [
            "high OWA-FW-DEFAULT-FORWARD 3",
            "low OWA-FW-FORWARD-ACCEPT 8"
        ]
    );
    // The word is not a policy, so firewall4 ends with an error. The same for a
    // wrong unit, and for an option that it reads but does not support.
    for (from, to) in [
        ("forward REJECT", "forward DENY"),
        ("forward REJECT", "synflood_rate 25/seconds"),
        ("forward REJECT", "disable_ipv6 never"),
    ] {
        let invalid = BASE.replace(from, to);
        let found = list(ConfigFile::Firewall, &invalid);
        assert!(found.contains(&"high OWA-FW-DEFAULTS-INVALID 3".to_string()), "{to}");
    }
    let without = BASE.replace("config defaults\noption input REJECT\noption forward REJECT\n", "");
    assert_eq!(
        list(ConfigFile::Firewall, &without),
        ["low OWA-FW-DEFAULTS-MISSING -"]
    );
    assert_eq!(
        with("config defaults\noption input ACCEPT\n"),
        ["medium OWA-FW-DEFAULTS-IGNORED 13"]
    );
}

#[test]
fn zones() {
    // The second one with the same name does not count.
    assert_eq!(
        with("config zone\noption name wan\noption input ACCEPT\n"),
        ["medium OWA-FW-ZONE-REPEATED 14"]
    );
    assert_eq!(
        with("config zone\noption name vpn\nlist device tun0\noption input ACCEPT\n"),
        ["info OWA-FW-ZONE-UNCLEAR 13"]
    );
    assert_eq!(
        with("config zone\noption input ACCEPT\n"),
        ["medium OWA-FW-SECTION-SKIPPED 13"]
    );
    // Switched off by a word that firewall4 does not know: skipped as well.
    assert_eq!(
        with("config zone\noption name x\noption enabled disabled\n"),
        ["medium OWA-FW-SECTION-SKIPPED 15"]
    );
    let family = BASE.replace("wan6\n", "wan6\noption family ipv4\n");
    assert_eq!(
        list(ConfigFile::Firewall, &family),
        ["info OWA-FW-ONE-FAMILY 12"]
    );
    let open = family.replace("forward REJECT", "forward ACCEPT");
    assert!(list(ConfigFile::Firewall, &open).contains(&"high OWA-FW-ONE-FAMILY 12".to_string()));
}

/// Line 6 is the network of the zone `lan`, line 7 its policy for input.
#[test]
fn outside_networks_in_an_inside_zone() {
    for network in ["list network wan", "option network 'lan wan'", "list device wan"] {
        let text = BASE.replace("list network lan", network);
        assert_eq!(
            list(ConfigFile::Firewall, &text),
            ["high OWA-FW-INPUT-ACCEPT 7"],
            "{network}"
        );
    }
    // Everything except one network, before the zone for the outside.
    let text = BASE.replace("list network lan", "list network '!guest'");
    assert_eq!(
        list(ConfigFile::Firewall, &text),
        ["high OWA-FW-INPUT-ACCEPT 7"]
    );
    // After it, the outside networks are taken already.
    assert_eq!(
        with("config zone\noption name rest\nlist network '!lan'\noption input ACCEPT\n"),
        ["info OWA-FW-ZONE-UNCLEAR 13"]
    );
    // Translated addresses: perhaps an outside network that is not in the policy.
    assert_eq!(
        with("config zone\noption name vpn\nlist network vpn\noption masq 1\n"),
        ["info OWA-FW-ZONE-UNCLEAR 13"]
    );
}

#[test]
fn skipped_zones() {
    // The given line is line 12.
    for line in [
        "option log yes",
        "option log_limit 10/minutes",
        "list network ''",
        "list extra x",
    ] {
        let text = BASE.replace("wan6\n", &format!("wan6\n{line}\n"));
        let found = list(ConfigFile::Firewall, &text);
        for expected in ["medium OWA-FW-SECTION-SKIPPED 12", "high OWA-FW-OUTSIDE-MISSING -"] {
            assert!(found.iter().any(|f| f == expected), "{line} {found:?}");
        }
    }
}

#[test]
fn outside_zone_with_another_name() {
    let text = BASE.replace("option name wan", "option name internet");
    assert!(list(ConfigFile::Firewall, &text).is_empty());
    let text = text
        .replace("list network wan6\n", "")
        .replace("list network wan\n", "list network modem\n");
    let missing = list(ConfigFile::Firewall, &text);
    assert_eq!(missing, ["high OWA-FW-OUTSIDE-MISSING -"]);
    let policy = Policy::new().with_outside_networks(&["modem"]);
    assert!(list_with(ConfigFile::Firewall, &text, &policy).is_empty());
    // One of two outside networks is in no zone.
    let policy = Policy::new().with_outside_networks(&["modem", "vpn"]);
    assert_eq!(
        list_with(ConfigFile::Firewall, &text, &policy),
        ["info OWA-FW-NETWORK-NO-ZONE -"]
    );
    let open = text.replace("defaults\noption input REJECT", "defaults\noption input ACCEPT");
    assert_eq!(
        list_with(ConfigFile::Firewall, &open, &policy),
        [
            "medium OWA-FW-DEFAULT-INPUT 2",
            "high OWA-FW-NETWORK-NO-ZONE -"
        ]
    );
}

#[test]
fn too_many_zones() {
    let more: String = (0..15)
        .map(|n| format!("config zone\noption name z{n}\nlist network n{n}\n"))
        .collect();
    let text = format!("{BASE}{more}");
    let findings = embedded_sec_openwrt_config_audit::audit::<32, 32>(
        ConfigFile::Firewall,
        Some(text.as_bytes()),
        &Policy::new(),
    );
    assert_eq!(findings.contains(FindingKind::TooManyZones), Some(true));
}

#[test]
fn forwardings() {
    for (src, dest, expected) in [
        ("lan", "wan", None),
        ("wan", "lan", Some("high OWA-FW-FORWARDING 13")),
        ("'*'", "lan", Some("high OWA-FW-FORWARDING 13")),
        ("wan", "'*'", Some("high OWA-FW-FORWARDING 13")),
        ("wan", "wan", Some("low OWA-FW-FORWARDING 13")),
        ("wan", "dmz", Some("medium OWA-FW-SECTION-SKIPPED 15")),
    ] {
        let text = format!("config forwarding\noption src {src}\noption dest {dest}\n");
        assert_eq!(with(&text), Vec::from_iter(expected), "{src} {dest}");
    }
    assert_eq!(
        with("config forwarding\noption src wan\n"),
        ["medium OWA-FW-SECTION-SKIPPED 13"]
    );
    assert_eq!(
        with("config forwarding\noption src wan\noption dest lan\noption enabled 0\n"),
        ["high OWA-FW-FORWARDING 13 off"]
    );
}

#[test]
fn rules_for_the_router() {
    for (lines, expected) in [
        // TCP and UDP if there is no protocol.
        ("", Some("high OWA-FW-RULE-ALL 15")),
        ("option dest_port 22", Some("high OWA-FW-RULE-MANAGEMENT 15")),
        ("option dest_port 20-30", Some("high OWA-FW-RULE-MANAGEMENT 15")),
        ("option dest_port '1000 443'", Some("high OWA-FW-RULE-MANAGEMENT 15")),
        ("option dest_port '!25'", Some("high OWA-FW-RULE-MANAGEMENT 15")),
        // Ports mean nothing with all protocols.
        ("option proto all\noption dest_port 51820", Some("high OWA-FW-RULE-ALL 15")),
        ("option proto '!esp'", Some("high OWA-FW-RULE-ALL 15")),
        ("option proto '!tcp'", Some("medium OWA-FW-RULE-ALL 15")),
        ("option proto '!tcpudp'", None),
        ("option proto udp", Some("medium OWA-FW-RULE-ALL 15")),
        // Other spellings of "all ports".
        ("option proto udp\noption dest_port 1-65535", Some("medium OWA-FW-RULE-ALL 15")),
        ("option dest_port 1-65535", Some("high OWA-FW-RULE-MANAGEMENT 15")),
        ("list dest_port '!22-23'\nlist dest_port '!80'\nlist dest_port '!443'", Some("high OWA-FW-RULE-ALL 15")),
        ("option proto udp\noption dest_port 51820", Some("info OWA-FW-RULE-PORT 15")),
        ("option proto udp\noption dest_port 443", Some("info OWA-FW-RULE-PORT 15")),
        ("option dest_port 2000-4000", Some("medium OWA-FW-RULE-PORT 15")),
        ("option proto icmp", None),
        // Few senders.
        ("option src_ip 192.0.2.0/24", Some("low OWA-FW-RULE-ALL 15")),
        ("option src_ip 0.0.0.0/0", Some("high OWA-FW-RULE-ALL 15")),
        ("option src_ip '!192.0.2.1'", Some("high OWA-FW-RULE-ALL 15")),
        ("option src_mac 02:00:00:00:00:01", Some("low OWA-FW-RULE-ALL 15")),
        // Refused by firewall4.
        ("option dest_port ssh", Some("medium OWA-FW-SECTION-SKIPPED 16")),
        ("option proto '!udp'\noption dest_port 22", Some("medium OWA-FW-SECTION-SKIPPED 17")),
        ("option proto 'tcp !udp'", Some("medium OWA-FW-SECTION-SKIPPED 16")),
        ("option family both", Some("medium OWA-FW-SECTION-SKIPPED 16")),
        ("option enabled 0", Some("high OWA-FW-RULE-ALL 15 off")),
    ] {
        assert_eq!(rule(lines), Vec::from_iter(expected), "{lines}");
    }
    // The last option counts.
    assert_eq!(
        rule("option dest_port 22\noption dest_port 25"),
        ["medium OWA-OPTION-REPEATED 17", "info OWA-FW-RULE-PORT 15"]
    );
    assert_eq!(
        rule("option proto 'tcp,udp'\noption dest_port 22"),
        ["medium OWA-VALUE-UNCLEAR 16"]
    );
    assert_eq!(
        rule("option proto '!udp'\noption icmp_type echo-request"),
        ["medium OWA-FW-SECTION-SKIPPED 17"]
    );
}

#[test]
fn rules_without_an_opening() {
    assert_eq!(
        with("config rule\noption src wan\n"),
        ["low OWA-FW-RULE-NO-TARGET 13"]
    );
    for text in [
        "config rule\noption src lan\noption target ACCEPT\n",
        // Without a source: what the router sends.
        "config rule\noption dest wan\noption target ACCEPT\n",
        "config rule\noption src wan\noption target MARK\noption set_mark 1\n",
        "config rule\noption src wan\noption target DROP\n",
    ] {
        assert!(with(text).is_empty(), "{text}");
    }
    // It blocks nothing that arrives.
    assert_eq!(
        with("config rule\noption dest_port 22\noption target DROP\n"),
        ["low OWA-FW-RULE-NO-SOURCE 13"]
    );
    assert_eq!(
        with("config rule\noption src wan\noption target ALLOW\n"),
        ["medium OWA-FW-SECTION-SKIPPED 15"]
    );
    // An empty target is the first one that firewall4 knows.
    assert_eq!(
        with("config rule\noption src wan\noption target ''\n"),
        ["medium OWA-VALUE-EMPTY 15", "high OWA-FW-RULE-ALL 15"]
    );
}

#[test]
fn rules_to_other_zones() {
    for (lines, expected) in [
        ("option dest lan", Some("high OWA-FW-RULE-INSIDE 15")),
        ("option dest '*'", Some("high OWA-FW-RULE-INSIDE 15")),
        ("option dest lan\noption dest_ip 2001:db8::5", Some("medium OWA-FW-RULE-INSIDE 15")),
        ("option dest lan\noption dest_port 1-65535", Some("high OWA-FW-RULE-INSIDE 15")),
        ("option dest lan\noption dest_port 25", Some("info OWA-FW-RULE-FORWARD 15")),
        ("option dest lan\noption dest_port 22", Some("medium OWA-FW-RULE-FORWARD 15")),
        ("option dest lan\noption proto esp", None),
        ("option dest wan", Some("info OWA-FW-RULE-FORWARD 15")),
    ] {
        assert_eq!(rule(lines), Vec::from_iter(expected), "{lines}");
    }
}

#[test]
fn order_of_rules() {
    let accept = "config rule\noption src wan\noption dest_port 8443\noption target ACCEPT\n";
    let block = "config rule\noption src wan\noption target DROP\n";
    // Line 13 is the first rule.
    assert_eq!(
        with(&format!("{accept}{block}")),
        ["info OWA-FW-RULE-PORT 16"]
    );
    assert_eq!(
        with(&format!("{block}{accept}")),
        ["info OWA-FW-RULE-NO-EFFECT 16"]
    );
    // Blocks one port after all are open.
    let open = "config rule\noption src wan\noption target ACCEPT\n";
    let block_one = "config rule\noption src wan\noption dest_port 22\noption target DROP\n";
    assert_eq!(
        with(&format!("{open}{block_one}")),
        ["high OWA-FW-RULE-ALL 15", "medium OWA-FW-RULE-NO-EFFECT 16"]
    );
    // Rules for all zones come first, although they are later in the file.
    let open_all = "config rule\noption src '*'\noption target ACCEPT\n";
    assert_eq!(
        with(&format!("{block_one}{open_all}")),
        ["high OWA-FW-RULE-ALL 19", "medium OWA-FW-RULE-NO-EFFECT 13"]
    );
    // Not comparable: the earlier rule is limited, switched off or narrower.
    for first in [
        "config rule\noption src wan\noption limit 1/s\noption target DROP\n",
        "config rule\noption src wan\noption enabled 0\noption target DROP\n",
        "config rule\noption src wan\noption proto udp\noption target DROP\n",
        "config rule\noption src wan\noption family ipv4\noption target DROP\n",
        "config rule\noption src wan\noption dest lan\noption target DROP\n",
    ] {
        let found = with(&format!("{first}{open}"));
        assert_eq!(found.len(), 1, "{first}");
        assert!(found[0].starts_with("high OWA-FW-RULE-ALL"), "{first}");
    }
}

/// Somebody may delete a rule that has no effect.
#[test]
fn a_rule_is_not_called_useless_without_certainty() {
    let open = "config rule\noption src wan\noption target ACCEPT\n";
    for first in [
        // Without a protocol firewall4 makes no rule.
        "config rule\noption src wan\noption proto ''\noption target DROP\n",
        "config rule\noption src wan\noption proto ' '\noption target DROP\n",
        "config rule\noption src wan\noption proto 'all bogus'\noption target DROP\n",
        // An unreadable line may have been a limit.
        "config rule\noption src wan\noption src_ip\noption target DROP\n",
        "config rule x\noption src wan\noption target DROP\nconfig rule x\noption name y\n",
    ] {
        let found = with(&format!("{first}{open}"));
        assert!(!found.iter().any(|f| f.contains("NO-EFFECT")), "{first} {found:?}");
        assert!(found.iter().any(|f| f.starts_with("high OWA-FW-RULE-ALL")), "{first}");
    }
    // Port 25 replaces port 22 in the first rule.
    let first = "config rule\noption src wan\noption dest_port 22\noption dest_port 25\noption target DROP\n";
    let later = "config rule\noption src wan\noption dest_port 22\noption target ACCEPT\n";
    assert_eq!(
        with(&format!("{first}{later}")),
        ["medium OWA-OPTION-REPEATED 16", "high OWA-FW-RULE-MANAGEMENT 21"]
    );
    // The later rule is uncertain.
    let block = "config rule\noption src wan\noption proto tcp\noption target DROP\n";
    let later = "config rule\noption src wan\noption proto udp\noption proto tcp\noption target ACCEPT\n";
    let found = with(&format!("{block}{later}"));
    assert!(!found.iter().any(|f| f.contains("NO-EFFECT")), "{found:?}");
}

#[test]
fn a_block_for_one_ip_version() {
    let block = "config rule\noption src wan\noption family ipv4\noption target DROP\n";
    // The policy of the zone blocks the rest.
    assert!(with(block).is_empty());
    let open = BASE.replace("wan6\noption input REJECT", "wan6\noption input ACCEPT");
    assert_eq!(
        list(ConfigFile::Firewall, &format!("{open}{block}")),
        [
            "high OWA-FW-INPUT-ACCEPT 12",
            "medium OWA-FW-RULE-ONE-FAMILY 15"
        ]
    );
}

#[test]
fn redirects() {
    let redirect = |lines: &str| with(&format!("config redirect\noption src wan\n{lines}\n"));
    let host = "option dest_ip 192.0.2.10\n";
    for (lines, expected) in [
        ("option src_dport 8080\noption dest_port 80", Some("high OWA-FW-REDIRECT-MANAGEMENT 13")),
        ("option src_dport 22", Some("high OWA-FW-REDIRECT-MANAGEMENT 13")),
        ("option src_dport 25", Some("info OWA-FW-REDIRECT-PORT 13")),
        ("option proto udp\noption src_dport 443", Some("info OWA-FW-REDIRECT-PORT 13")),
        ("", Some("high OWA-FW-REDIRECT-ALL 13")),
        ("option src_dport '80 443'", Some("medium OWA-FW-SECTION-SKIPPED 15")),
        ("option enabled off\noption src_dport 25", Some("info OWA-FW-REDIRECT-PORT 13 off")),
        ("option target SNAT", None),
        ("option src_dport 22\noption src_ip 192.0.2.7", Some("low OWA-FW-REDIRECT-MANAGEMENT 13")),
    ] {
        assert_eq!(redirect(lines), Vec::from_iter(expected), "{lines}");
    }
    // `!` has no effect in a redirect.
    assert_eq!(
        redirect("option proto '!tcp'\noption src_dport 22"),
        [
            "medium OWA-VALUE-UNCLEAR 15",
            "high OWA-FW-REDIRECT-MANAGEMENT 13"
        ]
    );
    for (lines, expected) in [
        ("option src_dport 2222\noption dest_port 22", "medium OWA-FW-REDIRECT-MANAGEMENT 13"),
        ("option src_dport 25", "info OWA-FW-REDIRECT-PORT 13"),
        // Everything that arrives goes to port 25 of the host.
        ("option dest_port 25", "medium OWA-FW-REDIRECT-PORT 13"),
        ("option proto all\noption src_dport 25", "medium OWA-FW-REDIRECT-ALL 13"),
        ("", "medium OWA-FW-REDIRECT-ALL 13"),
    ] {
        assert_eq!(redirect(&format!("{host}{lines}")), [expected], "{lines}");
    }
    assert_eq!(
        with("config redirect\noption src '*'\noption src_dport 25\n"),
        ["medium OWA-FW-SECTION-SKIPPED 14"]
    );
    assert!(with("config redirect\noption src lan\noption src_dport 53\n").is_empty());
}

#[test]
fn other_sections() {
    assert_eq!(
        with("config include\noption path /etc/extra.sh\n"),
        ["low OWA-FW-INCLUDE 13"]
    );
    assert!(with("config nat\noption src wan\n").is_empty());
    // An option that firewall4 does not support makes the rule broader.
    assert_eq!(
        rule("option extra '-m something'\noption dest_port 22"),
        ["medium OWA-OPTION-IGNORED 16", "high OWA-FW-RULE-MANAGEMENT 15"]
    );
    assert_eq!(
        rule("option dst_port 22"),
        ["medium OWA-OPTION-IGNORED 16", "high OWA-FW-RULE-ALL 15"]
    );
}

#[test]
fn own_management_ports() {
    let text = format!(
        "{BASE}config rule\noption src wan\noption dest_port 2222\noption target ACCEPT\n"
    );
    let policy = Policy::new().with_management_ports(&[2222]);
    let findings = run_with(ConfigFile::Firewall, &text, &policy);
    assert_eq!(findings.highest_severity(), Some(Severity::High));
    let findings = run_with(ConfigFile::Firewall, &text, &Policy::new());
    assert_eq!(findings.highest_severity(), Some(Severity::Info));
}
