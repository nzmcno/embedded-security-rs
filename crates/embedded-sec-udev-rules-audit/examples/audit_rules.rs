//! Audits two rules files. The second one opens a device that the first one closed.
//!
//! A real program reads all files of the rules directories from the image.

use embedded_sec_udev_rules_audit::{audit_files, Findings, RulesFile, Severity};

const CLOSED: &str = r#"KERNEL=="mem", GROUP="kmem", MODE="0640"
SUBSYSTEM=="usb", ATTR{idVendor}=="1209", GROUP="sensor", MODE="0660"
"#;

const OPEN: &str = r#"# For debugging.
SUBSYSTEM=="mem", MODE="0666"
SUBSYSTEM=="block", ACTION=="add", RUN+="/bin/sh -c 'echo $attr{device/model} >> /run/disks'"
"#;

fn main() {
    let files = [
        RulesFile::new("/usr/lib/udev/rules.d/50-device.rules", CLOSED.as_bytes()),
        RulesFile::new("/etc/udev/rules.d/90-local.rules", OPEN.as_bytes()),
    ];
    let findings: Findings<64> = audit_files(&files);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found in these files",
    };
    println!("{verdict}");
}
