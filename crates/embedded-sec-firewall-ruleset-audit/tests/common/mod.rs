//! Helpers for the integration tests. All addresses are from ranges for
//! documentation or private use, or stand for large blocks.

// Every test file uses only a part.
#![allow(dead_code)]

use embedded_sec_firewall_ruleset_audit::{audit, Findings, Settings};

pub type Many = Findings<128>;

/// Lets in replies, and nothing else. No findings.
pub const QUIET_V4: &str = "*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
COMMIT
";

/// The same for IPv6, with neighbour discovery.
pub const QUIET_V6: &str = "*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT
-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m hl --hl-eq 255 -j ACCEPT
COMMIT
";

/// A table with these policies and rules. INPUT is declared in line 2, FORWARD in
/// line 3, an empty chain `sub` in line 5; the rules begin in line 6.
pub fn filter(input: &str, forward: &str, rules: &str) -> String {
    format!(
        "*filter\n:INPUT {input} [0:0]\n:FORWARD {forward} [0:0]\n:OUTPUT DROP [0:0]\n\
         :sub - [0:0]\n{rules}\nCOMMIT\n"
    )
}

pub fn run(ipv4: &str, ipv6: Option<&str>, settings: &Settings<'_>) -> Many {
    audit::<32, 128, 128>(ipv4.as_bytes(), ipv6.map(str::as_bytes), settings)
}

/// Every finding as severity, code without prefix, and line, for example
/// `high PORT-OPEN 7`. The line is 0 if there is none.
pub fn short<const N: usize>(findings: &Findings<N>) -> Vec<String> {
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().strip_prefix("FWA-").unwrap();
            let line = finding.location.line().unwrap_or(0);
            format!("{} {code} {line}", finding.severity)
        })
        .collect()
}

/// Findings for an IPv4 text next to a quiet IPv6 text.
pub fn v4(text: &str) -> Vec<String> {
    short(&run(text, Some(QUIET_V6), &Settings::new()))
}

/// Findings for an IPv6 text next to a quiet IPv4 text.
pub fn v6(text: &str) -> Vec<String> {
    short(&run(QUIET_V4, Some(text), &Settings::new()))
}

/// INPUT with the policy DROP and these rules.
pub fn input(rules: &str) -> Vec<String> {
    v4(&filter("DROP", "DROP", rules))
}
