//! Audits `examples/smb.conf` and prints the findings.
//!
//! Run it with `cargo run --example audit`. It has not been run yet.

use embedded_sec_smb_config_audit::{audit, Policy, Program, Version};

fn main() {
    let program = Program::Samba(Some(Version::new(4, 18, 8)));
    let policy = Policy::new(program, &["wan0"], &["br-lan"]);
    let findings = audit::<48>(include_bytes!("smb.conf"), &policy);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings did not fit", findings.dropped());
    }
}
