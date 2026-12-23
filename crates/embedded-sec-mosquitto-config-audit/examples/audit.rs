//! Audits the two texts next to this file. Then audits a broker that lets everybody
//! in.

use embedded_sec_mosquitto_config_audit::{audit, Severity, Version};

const CONFIG: &str = include_str!("mosquitto.conf");
const ACL: &str = include_str!("acl.txt");
const OPEN: &str = "listener 1883\nallow_anonymous true\n";

fn main() {
    report("mosquitto.conf", CONFIG, Some(ACL));
    report("open broker", OPEN, None);
}

fn report(title: &str, config: &str, acl: Option<&str>) {
    // Up to 4 listeners and 32 findings.
    let findings = audit::<4, 32>(config.as_bytes(), acl.map(str::as_bytes), Version::V2_1);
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
