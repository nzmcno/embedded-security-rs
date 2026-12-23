//! Audits a configuration with several mistakes.
//!
//! The keys are artificial words. Do not write a real configuration into a
//! program or pass it on a command line; read it from its file.

use embedded_sec_wireguard_config_audit::{audit_text, Consumer, Severity};

const TEXT: &str = "[Interface]
Address = 10.0.0.1/24
PrivateKey = PRIVATE+PRIVATE+PRIVATE+PRIVATE+PRIVATE+KEY=
PostUp = nft -f /etc/wireguard/up.nft

[Peer]
PublicKey = PEER0001PEER0001PEER0001PEER0001PEER0001KEY=
AllowedIPs = 10.0.0.2/24

[Peer]
PublicKey = PEER0002PEER0002PEER0002PEER0002PEER0002KEY=
AllowedIPs = 10.0.0.3/24
";

fn main() {
    // Up to 8 peers, 32 prefixes and 32 findings.
    let findings = audit_text::<8, 32, 32>(TEXT.as_bytes(), Consumer::WgQuick);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "fix before use",
        Some(_) => "review",
        None => "nothing found",
    };
    println!("{verdict}");
}
