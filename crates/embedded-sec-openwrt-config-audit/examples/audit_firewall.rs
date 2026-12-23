//! Prints the findings for a made-up firewall configuration.

use embedded_sec_openwrt_config_audit::{audit, ConfigFile, Policy, Severity};

const FIREWALL: &str = "
config defaults
    option input 'REJECT'
    option output 'ACCEPT'
    option forward 'REJECT'

config zone
    option name 'lan'
    list network 'lan'
    option input 'ACCEPT'

config zone
    option name 'internet'
    list network 'wan'
    list network 'wan6'
    list network 'modem'
    option input 'REJECT'

# Meant for one port, but 'all' has no ports.
config rule
    option name 'tunnel'
    option src 'internet'
    option proto 'all'
    option dest_port '51820'
    option target 'ACCEPT'

# Never reached: the rule above has decided already.
config rule
    option name 'no-ssh'
    option src 'internet'
    option proto 'tcp'
    option dest_port '22'
    option target 'DROP'
";

fn main() {
    let policy = Policy::new().with_outside_networks(&["wan", "wan6", "modem"]);
    let findings = audit::<32, 32>(ConfigFile::Firewall, Some(FIREWALL.as_bytes()), &policy);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more", findings.dropped());
    }
    if findings.highest_severity() >= Some(Severity::Medium) {
        println!("Look at the findings before you use this file.");
    }
}
