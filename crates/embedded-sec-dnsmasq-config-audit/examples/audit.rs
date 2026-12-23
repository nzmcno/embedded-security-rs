//! Audits the file next to this one, and an open server for comparison.

use embedded_sec_dnsmasq_config_audit::{audit, Policy, Severity, Version};

const CONFIG: &str = include_str!("dnsmasq.conf");
const OPEN: &str = "enable-tftp\nserver=192.0.2.53\n";

fn main() {
    report("dnsmasq.conf", CONFIG);
    report("open server", OPEN);
}

fn report(title: &str, config: &str) {
    let policy = Policy::new(&["wan0"], &["br-lan"]).with_version(Version::new(2, 90));
    // Room for 48 findings.
    let findings = audit::<48>(&[config.as_bytes()], &policy);
    println!("{title}");
    for finding in findings.iter() {
        println!("  {finding}");
    }
    if findings.dropped() > 0 {
        println!("  {} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "fix",
        Some(_) => "review",
        None => "nothing found",
    };
    println!("  {verdict}");
}
