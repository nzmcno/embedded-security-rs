//! Audits a configuration in which four lines together open write access.
//!
//! A real program reads the text from the file.

use embedded_sec_snmpd_config_audit::{audit, Findings, Input, Severity};

const TEXT: &str = "agentaddress udp:161
com2sec station default example
group writers v2c station
access writers \"\" any noauth exact all all none
view all included .1
rouser monitor
createUser monitor SHA-256 not-a-real-one AES
";

fn main() {
    let findings: Findings<32> = audit(TEXT.as_bytes(), Input::Config);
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
