//! Evaluates a few synthetic flows against a policy and lists policy mistakes.
//! Nothing is blocked: the program only prints what the policy says.

use embedded_sec_flow_acl::{Direction, Flow, IpProtocol, RuleSet, Transport};

const POLICY: &str = "\
default deny
deny  dir in proto tcp dport 23
allow dir in proto tcp src 198.51.100.0/24 dport 22
allow dir in proto tcp src 198.51.100.8 dport 22   # redundant
deny  dir in proto tcp src 198.51.100.9 dport 22   # shadowed
deny  dir in proto tcp dport 22
allow dir in proto tcp dst 192.0.2.80
";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy: RuleSet<16> = RuleSet::parse(POLICY)?;

    println!("policy findings:");
    policy.analyze(|finding| println!("  [{:?}] {finding}", finding.severity()));

    let flows = [
        ("admin ssh", "198.51.100.7", Transport::tcp(50_000, 22)),
        ("stranger ssh", "203.0.113.7", Transport::tcp(50_000, 22)),
        ("web", "203.0.113.7", Transport::tcp(50_000, 443)),
        (
            "tcp fragment",
            "203.0.113.7",
            Transport::Protocol(IpProtocol::TCP),
        ),
    ];
    println!("verdicts:");
    for (name, src, transport) in flows {
        let flow = Flow::new(Direction::In, src.parse()?, "192.0.2.80".parse()?, transport)?;
        let verdict = policy.evaluate(&flow);
        println!(
            "  {name}: {} ({:?}, certain: {})",
            verdict.action(),
            verdict.basis(),
            verdict.is_certain()
        );
    }
    Ok(())
}
