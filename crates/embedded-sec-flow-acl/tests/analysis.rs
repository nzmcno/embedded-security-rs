//! Rule-set analysis with hand-derived expectations.

use embedded_sec_flow_acl::{Finding, RuleSet, Severity};

const NONE: [Finding; 0] = [];

fn findings(text: &str) -> Vec<Finding> {
    let set: RuleSet<16> = RuleSet::parse(text).unwrap();
    let mut out = Vec::new();
    set.analyze(|finding| out.push(finding));
    out
}

#[test]
fn clean_set_has_no_findings() {
    // Disjoint protocols and ports, narrow allows, default deny.
    assert_eq!(
        findings("allow proto tcp dport 443\nallow proto udp dport 53\ndeny proto icmp"),
        NONE
    );
}

#[test]
fn shadowed_by_wider_and_by_equal_rule() {
    // 192.0.2.128/25 is inside 192.0.2.0/24 and 22 is inside 1-1023.
    assert_eq!(
        findings(
            "deny proto tcp src 192.0.2.0/24 dport 1-1023\n\
             allow proto tcp src 192.0.2.128/25 dport 22"
        ),
        [Finding::Shadowed { rule: 1, by: 0 }]
    );
    assert_eq!(
        findings("allow proto udp dport 53\ndeny proto udp dport 53"),
        [Finding::Shadowed { rule: 1, by: 0 }]
    );
}

#[test]
fn redundant_to_an_earlier_rule() {
    assert_eq!(
        findings("deny src 192.0.2.0/24\ndeny src 192.0.2.7 proto tcp"),
        [Finding::Redundant { rule: 1, by: 0 }]
    );
    // Equal rules: only the later one is reported.
    assert_eq!(
        findings("deny proto icmp\ndeny proto icmp"),
        [Finding::Redundant { rule: 1, by: 0 }]
    );
}

#[test]
fn redundant_to_a_later_rule() {
    assert_eq!(
        findings("deny src 192.0.2.7 proto tcp\ndeny src 192.0.2.0/24"),
        [Finding::Redundant { rule: 0, by: 1 }]
    );
    // An opposite rule in between that does not touch rule 0 changes nothing.
    assert_eq!(
        findings("deny src 192.0.2.7 proto tcp\nallow proto udp dport 53\ndeny proto tcp"),
        [Finding::Redundant { rule: 0, by: 2 }]
    );
}

#[test]
fn opposite_rule_in_between_prevents_later_redundancy() {
    // Rule 0 protects .7 from the allow in rule 1, so it is needed.
    assert_eq!(
        findings(
            "deny src 192.0.2.7\n\
             allow src 192.0.2.0/24\n\
             deny src 192.0.0.0/16"
        ),
        [
            Finding::Generalizing { rule: 1, of: 0 },
            Finding::Generalizing { rule: 2, of: 1 },
        ]
    );
}

#[test]
fn shadowed_rule_in_between_prevents_later_redundancy() {
    // Rule 1 is shadowed by rule 0. Removing rule 0 would activate it and allow
    // TCP port 22 from .7, so rule 0 must not be called redundant to rule 2.
    assert_eq!(
        findings(
            "deny src 192.0.2.0/24\n\
             allow src 192.0.2.7 proto tcp dport 22\n\
             deny src 192.0.0.0/16"
        ),
        [Finding::Shadowed { rule: 1, by: 0 }]
    );
}

#[test]
fn generalizing_rule() {
    assert_eq!(
        findings("allow proto tcp src 198.51.100.0/24 dport 22\ndeny proto tcp dport 22"),
        [Finding::Generalizing { rule: 1, of: 0 }]
    );
}

#[test]
fn correlated_rules() {
    // Rule 0 is narrower in source, rule 1 is narrower in destination.
    assert_eq!(
        findings(
            "allow proto tcp src 198.51.100.0/24 dport 80\n\
             deny proto tcp dst 192.0.2.0/24 dport 80"
        ),
        [Finding::Correlated { rule: 1, with: 0 }]
    );
    // Partially overlapping port intervals 0-45 and 23-80.
    assert_eq!(
        findings("deny proto tcp dport 0-45\nallow proto tcp dport 23-80"),
        [Finding::Correlated { rule: 1, with: 0 }]
    );
    // Same action: no anomaly.
    assert_eq!(
        findings("allow proto tcp dport 0-45\nallow proto tcp dport 23-80"),
        NONE
    );
}

#[test]
fn different_directions_or_ip_versions_are_unrelated() {
    assert_eq!(
        findings("allow dir in proto tcp dport 22\ndeny dir out proto tcp dport 22"),
        NONE
    );
    assert_eq!(findings("deny src 0.0.0.0/0\nallow src ::/0 proto icmpv6"), NONE);
}

#[test]
fn overly_broad_allow() {
    assert_eq!(findings("allow"), [Finding::OverlyBroadAllow { rule: 0 }]);
    assert_eq!(
        findings("allow proto udp sport 53"),
        [Finding::OverlyBroadAllow { rule: 0 }]
    );
    // An unreachable allow is reported as shadowed only.
    assert_eq!(findings("deny\nallow"), [Finding::Shadowed { rule: 1, by: 0 }]);
}

#[test]
fn default_allow_and_empty_set() {
    assert_eq!(findings(""), [Finding::EmptyRuleSet]);
    assert_eq!(
        findings("default allow"),
        [Finding::EmptyRuleSet, Finding::DefaultAllow]
    );
    assert_eq!(findings("default allow\ndeny proto tcp dport 23"), [Finding::DefaultAllow]);
}

#[test]
fn union_shadowing_is_a_documented_blind_spot() {
    // Rules 0 and 1 together cover ports 0-200, so rule 2 never decides
    // anything, but neither covers 50-150 alone.
    assert_eq!(
        findings(
            "deny proto tcp dport 0-100\n\
             deny proto tcp dport 101-200\n\
             allow proto tcp dport 50-150"
        ),
        [
            Finding::Correlated { rule: 2, with: 0 },
            Finding::Correlated { rule: 2, with: 1 },
        ]
    );
}

/// The twelve-rule example of Al-Shaer et al. 2005, figure 1, with its addresses
/// replaced by documentation ranges:
/// 140.192.37.0/24 -> 192.0.2.0/24, 161.120.33.40 -> 198.51.100.40,
/// 140.192.38.* -> 203.0.113.0/25, 161.120.35.* -> 203.0.113.128/25.
/// Paper rule n is index n - 1 here.
#[test]
fn published_example_policy() {
    let found = findings(
        "deny  proto tcp src 192.0.2.20 dport 80\n\
         allow proto tcp src 192.0.2.0/24 dport 80\n\
         allow proto tcp dst 198.51.100.40 dport 80\n\
         deny  proto tcp src 192.0.2.0/24 dst 198.51.100.40 dport 80\n\
         deny  proto tcp src 192.0.2.30 dport 21\n\
         allow proto tcp src 192.0.2.0/24 dport 21\n\
         allow proto tcp src 192.0.2.0/24 dst 198.51.100.40 dport 21\n\
         deny  proto tcp\n\
         allow proto udp src 192.0.2.0/24 dst 198.51.100.40 dport 53\n\
         allow proto udp dst 198.51.100.40 dport 53\n\
         allow proto udp src 203.0.113.0/25 dst 203.0.113.128/25\n\
         deny  proto udp",
    );
    // Relations the paper's text states: rule 2 generalizes 1, rules 1 and 3 are
    // correlated, rule 7 is redundant to 6 and rule 9 to 10. It names rule 3 as
    // shadowing rule 4; rule 2 does so as well and comes first, and this crate
    // reports the first covering rule. The generalizations by rules 6, 8 and 12
    // follow from the same definition. Rule 11 is "irrelevant" in the paper,
    // which needs topology knowledge this crate does not have.
    assert_eq!(
        found,
        [
            Finding::Generalizing { rule: 1, of: 0 },
            Finding::Correlated { rule: 2, with: 0 },
            Finding::Shadowed { rule: 3, by: 1 },
            Finding::Generalizing { rule: 5, of: 4 },
            Finding::Redundant { rule: 6, by: 5 },
            Finding::Generalizing { rule: 7, of: 1 },
            Finding::Generalizing { rule: 7, of: 2 },
            Finding::Generalizing { rule: 7, of: 5 },
            Finding::Generalizing { rule: 11, of: 8 },
            Finding::Generalizing { rule: 11, of: 9 },
            Finding::Generalizing { rule: 11, of: 10 },
            Finding::Redundant { rule: 8, by: 9 },
        ]
    );
}

#[test]
fn codes_and_severities_are_stable() {
    let expected = [
        (Finding::Shadowed { rule: 1, by: 0 }, "FACL-001", Severity::Error),
        (Finding::Redundant { rule: 1, by: 0 }, "FACL-002", Severity::Warning),
        (Finding::Correlated { rule: 1, with: 0 }, "FACL-003", Severity::Warning),
        (Finding::Generalizing { rule: 1, of: 0 }, "FACL-004", Severity::Info),
        (Finding::OverlyBroadAllow { rule: 0 }, "FACL-005", Severity::Warning),
        (Finding::DefaultAllow, "FACL-006", Severity::Warning),
        (Finding::EmptyRuleSet, "FACL-007", Severity::Warning),
    ];
    for (finding, code, severity) in expected {
        assert_eq!((finding.code(), finding.severity()), (code, severity));
    }
}
