//! Audits `examples/miniupnpd.conf` and prints the findings.
//!
//! Run it with `cargo run --example audit`. It has not been run yet.

use embedded_sec_miniupnpd_config_audit::{audit, Firewall, Network, Setup, Version};

fn main() {
    let home: Vec<Network> = Network::new([192, 168, 1, 0], 24).into_iter().collect();
    let setup = Setup::unknown()
        .with_version(Version::new(2, 3, 3))
        .with_firewall(Firewall::Netfilter)
        .with_home_networks(&home);
    let findings = audit::<48>(include_bytes!("miniupnpd.conf"), &setup);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings did not fit", findings.dropped());
    }
}
