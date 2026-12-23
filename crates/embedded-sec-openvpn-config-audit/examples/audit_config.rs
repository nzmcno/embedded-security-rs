//! Audits a client configuration that connects well and protects badly.
//!
//! A real program reads the text from the file.

use embedded_sec_openvpn_config_audit::{audit, Findings, Severity, Version};

const TEXT: &str = "client
dev tun
remote vpn.example.net 1194
ca ca.crt
cert client.crt
key client.key
remote-cert-tls client
cipher BF-CBC
management 0.0.0.0 7505
";

fn main() {
    let findings: Findings<32> = audit(TEXT.as_bytes(), Some(Version::V2_6));
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found",
    };
    println!("{verdict}");
}
