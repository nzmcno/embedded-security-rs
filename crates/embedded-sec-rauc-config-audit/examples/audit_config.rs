//! Audits a configuration that looks safer than it is.
//!
//! A real program reads the text from the file.

use embedded_sec_rauc_config_audit::{audit_config, Findings, RaucVersion, Severity};

const TEXT: &str = "\
[system]
compatible=example-board
bootloader=uboot
bundle-formats=+verity
min-bundle-version=2.0

[keyring]
path=/etc/rauc/ca.cert.pem
check-crl=true
check-crl=false

[slot.rootfs.0]
device=/dev/mmcblk0p2
type=ext4
bootname=A

[slot.bootloader.0]
device=/dev/mmcblk0p1
";

fn main() {
    let version = Some(RaucVersion::new(1, 14, 0));
    let findings: Findings<32> = audit_config(TEXT.as_bytes(), version);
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
