//! Audits `chrony.conf` next to this file.

use embedded_sec_time_sync_config_audit::{audit, Clock, Policy, Program, Version};

const CONFIG: &[u8] = include_bytes!("chrony.conf");

fn main() {
    let policy = Policy::new(Program::Chrony)
        .with_version(Version::new(4, 6, 1))
        .with_clock(Clock::NoBattery);

    // Room for 48 findings.
    let findings = audit::<48>(&[CONFIG], &policy);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more", findings.dropped());
    }
}
