//! Audits a configuration that looks safer than it is.
//!
//! A real program reads the text from the file, or from the output of `sshd -T`.

use embedded_sec_sshd_config_audit::{audit, Findings, Input, OpenSshVersion, Severity};

const TEXT: &str = "PermitRootLogin prohibit-password
PasswordAuthentication no
UsePAM yes
X11Forwarding no
PermitRootLogin no

Match Address 192.0.2.0/24
    PermitRootLogin yes
";

fn main() {
    let version = Some(OpenSshVersion::new(9, 9));
    let findings: Findings<32> = audit(TEXT.as_bytes(), Input::File, version);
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
