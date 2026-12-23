//! What the rules do together. The rules begin in line 6.

mod common;

use common::{check_rules, list, run, setup, version, QUIET};
use embedded_sec_miniupnpd_config_audit::{FindingKind, Network, Setup};
use std::net::Ipv4Addr;

fn network(address: [u8; 4], prefix: u8) -> Network {
    Network::new(address, prefix).expect("the prefix is valid")
}

#[test]
fn no_rules() {
    check_rules(&setup(), &[("", &["medium UPD-RULES-NONE -"])]);
    assert_eq!(
        list(QUIET, &Setup::unknown()),
        [
            "info UPD-VERSION-UNKNOWN -",
            "info UPD-IPV6-NO-RULES -",
            "medium UPD-RULES-NONE -",
        ]
    );
    // Programs can open ports for other devices, too.
    assert_eq!(
        list("ext_ifname=wan0\nlistening_ip=br-lan\n", &version(2, 3, 3)),
        [
            "medium UPD-VERSION-UPNP -",
            "high UPD-SECURE-MODE-OFF -",
            "info UPD-IPV6-NO-RULES -",
            "low UPD-CLEAN-OFF -",
            "low UPD-UUID-EXAMPLE -",
            "high UPD-RULES-NONE -",
        ]
    );
}

#[test]
fn open_end_and_everything() {
    check_rules(
        &setup(),
        &[
            (
                "allow 1024-65535 192.168.1.0/24 1024-65535",
                &["medium UPD-RULES-OPEN-END -", "info UPD-ALLOW-INNER-ADMIN 6"],
            ),
            (
                "allow 0-65535 0.0.0.0/0 0-65535",
                &["medium UPD-ALLOW-EVERYTHING 6"],
            ),
            // Two halves, and without port 0.
            (
                "allow 1-65535 0.0.0.0/1 1-65535\nallow 1-65535 128.0.0.0/1 1-65535",
                &["medium UPD-ALLOW-EVERYTHING 7 <6"],
            ),
            (
                "deny 1-65535 0.0.0.0/1 1-65535\ndeny 1-65535 128.0.0.0/1 1-65535",
                &[],
            ),
            // One inner port is left.
            (
                "deny 0-65535 0.0.0.0/0 0-79\ndeny 0-65535 0.0.0.0/0 81-65535",
                &["medium UPD-RULES-OPEN-END -"],
            ),
        ],
    );
}

#[test]
fn what_is_allowed() {
    check_rules(
        &setup(),
        &[
            (
                "allow 1024-65535 0.0.0.0/0 1024-65535\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["info UPD-ALLOW-WIDE 6", "info UPD-ALLOW-INNER-ADMIN 6"],
            ),
            (
                "allow 80 192.168.1.10/32 80\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["low UPD-ALLOW-OUTER-LOW 6", "low UPD-ALLOW-INNER-LOW 6"],
            ),
            (
                "allow 80-90 192.168.1.0/24 8000-8100\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["medium UPD-ALLOW-OUTER-LOW 6", "info UPD-ALLOW-INNER-ADMIN 6"],
            ),
            // The low ports are denied before.
            (
                "deny 0-1023 0.0.0.0/0 0-65535\ndeny 0-65535 0.0.0.0/0 0-1023\n\
                 allow 0-65535 192.168.1.0/24 0-5000\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["info UPD-ALLOW-INNER-ADMIN 8"],
            ),
        ],
    );
}

#[test]
fn order() {
    check_rules(
        &setup(),
        &[
            (
                "allow 1024-65535 192.168.1.0/24 1024-65535\n\
                 deny 1024-65535 192.168.1.50/32 1024-65535\n\
                 deny 0-65535 0.0.0.0/0 0-65535",
                &["medium UPD-DENY-NO-EFFECT 7 <6", "info UPD-ALLOW-INNER-ADMIN 6"],
            ),
            (
                "allow 1024-65535 192.168.1.0/24 1024-65535\n\
                 deny 0-65535 192.168.1.50/32 0-65535\n\
                 deny 0-65535 0.0.0.0/0 0-65535",
                &["low UPD-DENY-PARTLY 7 <6", "info UPD-ALLOW-INNER-ADMIN 6"],
            ),
            (
                "deny 0-65535 192.168.1.50/32 0-65535\n\
                 allow 1024-65535 192.168.1.0/24 1024-65535\n\
                 deny 0-65535 0.0.0.0/0 0-65535",
                &["info UPD-ALLOW-INNER-ADMIN 7"],
            ),
            (
                "deny 0-65535 0.0.0.0/0 0-65535\nallow 2000 192.168.1.5/32 2000",
                &["low UPD-RULE-NO-EFFECT 7 <6"],
            ),
            // No single rule covers the third one.
            (
                "allow 2000-2999 192.168.1.0/24 1-65535\n\
                 allow 3000-4000 192.168.1.0/24 1-65535\n\
                 deny 2500-3500 192.168.1.0/24 0-65535\n\
                 deny 0-65535 0.0.0.0/0 0-65535",
                &[
                    "medium UPD-ALLOW-INNER-LOW 6",
                    "medium UPD-ALLOW-INNER-LOW 7",
                    "medium UPD-DENY-NO-EFFECT 8 <6",
                    "info UPD-ALLOW-INNER-ADMIN 6",
                ],
            ),
        ],
    );
}

#[test]
fn texts_protect_nothing() {
    check_rules(
        &setup(),
        &[
            (
                "allow 0-65535 0.0.0.0/0 0-65535 game\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["low UPD-RULE-TEXT 6", "medium UPD-ALLOW-EVERYTHING 6"],
            ),
            (
                "allow 2000 192.168.1.5/32 2000\ndeny 0-65535 0.0.0.0/0 0-65535 \"x\"",
                &["low UPD-RULE-TEXT 7", "medium UPD-RULES-OPEN-END -"],
            ),
        ],
    );
}

#[test]
fn spelling() {
    check_rules(
        &setup(),
        &[
            (
                "allow 2000 192.168.1.5/32 2000\ndeny 0-65535 0.0.0.0 0-65535",
                &["medium UPD-RULE-MASK-MISSING 7", "medium UPD-RULES-OPEN-END -"],
            ),
            (
                "allow 2000 192.168.1.5/24 2000\ndeny 0-65535 0.0.0.0/0 0-65535 # all",
                &["low UPD-RULE-HOST-BITS 6"],
            ),
            (
                "allow 2000 192.168.1.0/0.0.0.255 2000\ndeny 0-65535 0.0.0.0/0 0-65535",
                &[
                    "medium UPD-RULE-MASK-ODD 6",
                    "low UPD-RULE-HOST-BITS 6",
                    "info UPD-ALLOW-WIDE 6",
                ],
            ),
            (
                "allow 2000 192.168.010.5/32 2000\ndeny 0-65535 0.0.0.0/0.0.0.0 0-65535",
                &["low UPD-RULE-OCTAL 6"],
            ),
            (
                "allow 2000 home 2000\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["medium UPD-RULE-UNREADABLE 6"],
            ),
            // A rule that cannot be read is no protection.
            (
                "deny all",
                &["medium UPD-RULE-UNREADABLE 6", "medium UPD-RULES-NONE -"],
            ),
            (
                "Deny 0-65535 0.0.0.0/0 0-65535",
                &["medium UPD-LINE-INVALID 6", "medium UPD-RULES-NONE -"],
            ),
        ],
    );
}

/// `0/0` is everything in all versions.
#[test]
fn short_addresses() {
    check_rules(
        &setup(),
        &[
            (
                "allow 0-65535 0/0 0-65535\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["medium UPD-ALLOW-EVERYTHING 6", "medium UPD-DENY-NO-EFFECT 7 <6"],
            ),
            ("deny 0-65535 0/0 0-65535", &[]),
        ],
    );
}

#[test]
fn old_versions_read_rules_differently() {
    check_rules(
        &version(2, 3, 9),
        &[
            // The empty mask is /0.
            (
                "allow 0-65535 192.168.1.0/ 0-65535",
                &[
                    "low UPD-RULE-HOST-BITS 6",
                    "medium UPD-VERSION-UPNP -",
                    "medium UPD-ALLOW-EVERYTHING 6",
                ],
            ),
            // The text is ignored, so the rule holds for everybody.
            (
                "deny 0-65535 0.0.0.0/0 0-65535 \"x\"",
                &["low UPD-RULE-TEXT 6", "medium UPD-VERSION-UPNP -"],
            ),
        ],
    );
    // If the version is not stated, only an `allow` counts.
    check_rules(
        &Setup::unknown(),
        &[
            (
                "allow 0-65535 192.168.1.0/ 0-65535",
                &[
                    "medium UPD-RULE-UNREADABLE 6",
                    "info UPD-VERSION-UNKNOWN -",
                    "medium UPD-ALLOW-EVERYTHING 6",
                ],
            ),
            (
                "deny 0-65535 0.0.0.0/ 0-65535",
                &[
                    "medium UPD-RULE-UNREADABLE 6",
                    "info UPD-VERSION-UNKNOWN -",
                    "medium UPD-RULES-NONE -",
                ],
            ),
        ],
    );
}

#[test]
fn home_networks() {
    let home = [network([192, 168, 1, 1], 24)];
    let known = setup().with_home_networks(&home);
    check_rules(
        &known,
        &[
            (
                "allow 1024-65535 192.168.1.0/24 1024-65535\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["info UPD-ALLOW-INNER-ADMIN 6"],
            ),
            (
                "allow 2000 192.168.0.0/16 2000\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["info UPD-ALLOW-WIDE 6"],
            ),
            (
                "allow 2000 192.168.2.0/24 2000\ndeny 0-65535 0.0.0.0/0 0-65535",
                &["low UPD-ALLOW-OTHER 6"],
            ),
            // Here, programs can open ports for these addresses.
            (
                "secure_mode=no\n\
                 allow 2000 192.168.2.0/24 2000\ndeny 0-65535 0.0.0.0/0 0-65535",
                &[
                    "low UPD-VALUE-REPEATED 6 <3",
                    "high UPD-SECURE-MODE-OFF 6",
                    "medium UPD-ALLOW-OTHER 7",
                ],
            ),
            // Nobody else can ask for ports, so this is everything.
            (
                "allow 0-65535 192.168.1.0/24 0-65535",
                &["medium UPD-ALLOW-EVERYTHING 6"],
            ),
            ("deny 0-65535 192.168.1.0/24 0-65535", &[]),
            // Programs can ask for ports of other devices.
            (
                "enable_natpmp=yes\npcp_allow_thirdparty=yes\n\
                 allow 0-65535 192.168.1.0/24 0-65535",
                &[
                    "info UPD-PROTOCOLS-BOTH -",
                    "high UPD-THIRD-PARTY 7",
                    "high UPD-RULES-OPEN-END -",
                    "high UPD-ALLOW-EVERYTHING 8",
                ],
            ),
        ],
    );
    let halves = [network([10, 0, 0, 0], 25), network([10, 0, 0, 128], 25)];
    check_rules(
        &setup().with_home_networks(&halves),
        &[(
            "allow 2000 10.0.0.0/24 2000\ndeny 0-65535 0.0.0.0/0 0-65535",
            &[],
        )],
    );
}

#[test]
fn too_many_rules() {
    let mut text = String::from(QUIET);
    for port in 1..=64 {
        text += &format!("deny {port} 10.0.0.1/32 1\n");
    }
    // The last rule is not judged, but it may close the end.
    text += "deny 0-65535 0.0.0.0/0 0-65535\n";
    assert_eq!(
        list(&text, &setup()),
        ["info UPD-IPV6-NO-RULES -", "medium UPD-RULES-TOO-MANY -"]
    );
}

/// 15 rules leave 31 blocks with all addresses. Each of the next 16 rules looks at
/// two other bits of the address, so each block falls into 65536 parts.
#[test]
fn too_complex_rules() {
    let mut text = String::from(QUIET);
    for port in 1..=15 {
        text += &format!("deny {} 0.0.0.0/0 1\n", port * 1000);
    }
    for pair in 0..16 {
        let bits = Ipv4Addr::from(3_u32 << (2 * pair));
        text += &format!("deny 0-65535 {bits}/{bits} 0-65535\n");
    }
    let findings = run(&text, &setup());
    assert_eq!(findings.contains(FindingKind::RulesTooComplex), Some(true));
    // Nothing is claimed from what was not compared.
    assert_eq!(findings.contains(FindingKind::RuleNoEffect), Some(false));
    assert_eq!(findings.contains(FindingKind::DenyNoEffect), Some(false));
}
