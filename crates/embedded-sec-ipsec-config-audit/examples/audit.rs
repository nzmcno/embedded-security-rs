//! Audits `swanctl.conf` next to this file.

use embedded_sec_ipsec_config_audit::{audit, Format, Policy, Source, Version};

const CONFIG: &[u8] = include_bytes!("swanctl.conf");

fn main() {
    let policy = Policy::new().with_version(Version::new(5, 9, 14));
    let sources = [Source::new(Format::Swanctl, CONFIG)];

    // Room for 64 findings.
    let findings = audit::<64>(&sources, &policy);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more", findings.dropped());
    }
}
