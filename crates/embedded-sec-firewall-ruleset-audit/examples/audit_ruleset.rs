//! Audits a ruleset with several gaps.
//!
//! On a gateway the texts come from `iptables-save` and `ip6tables-save`. Compare
//! with `nft list ruleset`, which shows what these programs leave out.

use embedded_sec_firewall_ruleset_audit::{audit, Settings, Severity};

const IPV4: &str = "*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 1883 -m limit --limit 9/sec -j ACCEPT
-A INPUT -j DROP
-A INPUT -i br0 -p tcp -m tcp --dport 80 -j ACCEPT
COMMIT
";

const IPV6: &str = "*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
";

fn main() {
    let settings = Settings::new().with_outside_interfaces(&["eth0"]);
    // Up to 16 chains and 64 rules in a table, and 32 findings.
    let findings = audit::<16, 64, 32>(IPV4.as_bytes(), Some(IPV6.as_bytes()), &settings);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review and fix",
        Some(_) => "review",
        None => "nothing found in the parts that were evaluated",
    };
    println!("{verdict}");
}
