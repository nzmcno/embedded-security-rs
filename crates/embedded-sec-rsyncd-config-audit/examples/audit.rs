//! Judges the made-up configuration in `examples/rsyncd.conf`.

use embedded_sec_rsyncd_config_audit::{audit, Policy, Reach, Severity, Version};

fn main() {
    let config = include_bytes!("rsyncd.conf");
    let policy = Policy::new()
        .with_version(Version::new(3, 4, 1))
        .with_public_modules(&["pictures"])
        .with_reach(Reach::LocalNetwork);
    let findings = audit::<32>(config, &[], &policy);

    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more", findings.dropped());
    }
    if findings.highest_severity() == Some(Severity::High) {
        println!("Look at the findings with [high] first.");
    }
}
