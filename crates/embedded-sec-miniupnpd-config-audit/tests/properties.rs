//! Properties over arbitrary input.

mod common;

use common::{list, run, setup, version, QUIET};
use embedded_sec_miniupnpd_config_audit::{
    audit, Firewall, FindingKind, Network, Setup, Severity, Version,
};
use proptest::prelude::*;

fn check_text(text: &[u8]) {
    let home: Vec<Network> = Network::new([10, 0, 0, 0], 24).into_iter().collect();
    for setup in [
        Setup::unknown(),
        setup()
            .with_firewall(Firewall::Netfilter)
            .with_home_networks(&home),
        version(2, 1, 0).with_firewall(Firewall::Pf),
    ] {
        let all = audit::<1024>(text, &setup);
        let lines = text.split(|byte| *byte == b'\n').count();
        for finding in all.iter() {
            assert!(finding.count >= 1);
            for line in [finding.line, finding.related].into_iter().flatten() {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        let few = audit::<2>(text, &setup);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let _ = audit::<0>(text, &setup);
    }
}

/// A line with a setting that is often valid.
fn setting() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "ext_ifname",
        "ext_ifname6",
        "listening_ip",
        "ext_ip",
        "ext_allow_private_ipv4",
        "ext_perform_stun",
        "ext_stun_host",
        "enable_upnp",
        "enable_natpmp",
        "secure_mode",
        "pcp_allow_thirdparty",
        "min_lifetime",
        "max_lifetime",
        "clean_ruleset_interval",
        "http_port",
        "lease_file",
        "log_level",
        "uuid",
        "presentation_url",
        "ipv6_disable",
        "anchor",
        "upnp_nat_chain",
        "other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "",
            "yes",
            "no",
            "0",
            "600",
            "-1",
            "99999999999999999999",
            "wan0",
            "wan0/0 eth1",
            "10.0.0.1/24",
            "1.2.3.4/255.0.255.0",
            "/tmp/../a",
            "/",
            "http://a:b@c/",
            "yes # x",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    (name, value).prop_map(|(name, value)| format!("{name}={value}"))
}

fn ports() -> impl Strategy<Value = (u16, u16)> {
    prop_oneof![
        Just((0_u16, 65535_u16)),
        Just((1024_u16, 65535_u16)),
        any::<(u16, u16)>().prop_map(|(a, b)| (a.min(b), a.max(b))),
        (0_u16..4).prop_map(|port| (port, port)),
    ]
}

/// Numbers of a rule: whether it allows, outer ports, address, mask, inner ports.
type Numbers = (bool, (u16, u16), [u8; 4], [u8; 4], (u16, u16));

fn rule() -> impl Strategy<Value = Numbers> {
    let mask = prop_oneof![
        Just([0_u8, 0, 0, 0]),
        Just([255_u8, 255, 255, 0]),
        Just([255_u8, 255, 255, 255]),
        Just([128_u8, 0, 0, 0]),
        any::<[u8; 4]>(),
    ];
    let address = prop_oneof![Just([10_u8, 0, 0, 1]), any::<[u8; 4]>()];
    (any::<bool>(), ports(), address, mask, ports())
}

fn write_rule((is_allow, outer, address, mask, inner): Numbers) -> String {
    let word = if is_allow { "allow" } else { "deny" };
    let dotted = |bytes: [u8; 4]| std::net::Ipv4Addr::from(bytes);
    format!(
        "{word} {}-{} {}/{} {}-{}",
        outer.0,
        outer.1,
        dotted(address),
        dotted(mask),
        inner.0,
        inner.1
    )
}

/// The first rule that fits decides, as in the program. `None` if none fits.
fn decision(rules: &[Numbers], outer: u16, address: u32, inner: u16) -> Option<bool> {
    let fits = |ports: (u16, u16), port: u16| ports.0 <= port && port <= ports.1;
    rules
        .iter()
        .find(|rule| {
            let mask = u32::from_be_bytes(rule.3);
            fits(rule.1, outer)
                && (u32::from_be_bytes(rule.2) ^ address) & mask == 0
                && fits(rule.4, inner)
        })
        .map(|rule| rule.0)
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(text in prop::collection::vec(any::<u8>(), 0..600)) {
        check_text(&text);
    }

    #[test]
    fn arbitrary_lines_never_panic(
        lines in prop::collection::vec(
            prop_oneof![
                4 => setting(),
                4 => rule().prop_map(write_rule),
                1 => any::<String>(),
            ],
            0..40,
        ),
    ) {
        check_text(lines.join("\n").as_bytes());
    }

    /// If any single request is accepted because no rule fits, there is a finding. If
    /// a request is refused, not everything is allowed.
    #[test]
    fn rules_agree_with_single_requests(
        rules in prop::collection::vec(rule(), 1..12),
        requests in prop::collection::vec((1_u16.., any::<u32>(), 1_u16..), 1..40),
    ) {
        let mut text = String::from(QUIET);
        for rule in &rules {
            text += &write_rule(*rule);
            text.push('\n');
        }
        let findings = run(&text, &setup());
        let is_complete = findings.contains(FindingKind::RulesTooComplex) == Some(false);
        for (outer, address, inner) in requests {
            match decision(&rules, outer, address, inner) {
                None if is_complete => {
                    prop_assert_eq!(findings.contains(FindingKind::RulesOpenEnd), Some(true));
                }
                Some(false) => {
                    let found = findings.contains(FindingKind::AllowEverything);
                    prop_assert_eq!(found, Some(false));
                }
                _ => {}
            }
        }
    }

    /// Another name for an interface changes nothing.
    #[test]
    fn output_does_not_depend_on_names(name in "x[a-z0-9]{0,14}") {
        let result = |name: &str| {
            list(&format!("ext_ifname={name}\nlistening_ip={name}\n"), &setup())
        };
        prop_assert_eq!(result(&name), result("wan0"));
    }

    /// Whatever a version gives as a finding for a text without settings, a missing
    /// version gives, too, apart from known weaknesses.
    #[test]
    fn unknown_version_is_never_better(minor in 0_u8..=3, patch in 0_u32..=14) {
        let text = "ext_ifname=wan0\nlistening_ip=1.2.3.4\nmin_lifetime=60\nmax_lifetime=100\n";
        let known = Setup::unknown().with_version(Version::new(2, minor, patch));
        let unknown = run(text, &Setup::unknown());
        for finding in run(text, &known).iter() {
            if finding.kind == FindingKind::VersionUpnp {
                continue;
            }
            let worst = unknown
                .iter()
                .filter(|other| other.kind == finding.kind)
                .map(|other| other.severity)
                .max();
            prop_assert!(worst >= Some(finding.severity));
        }
        prop_assert_eq!(unknown.highest_severity(), Some(Severity::High));
    }
}
