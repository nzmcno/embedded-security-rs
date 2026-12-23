//! Audits a table with a writable system, an open card and a password.
//!
//! A real program reads the text from the image.

use embedded_sec_fstab_audit::{audit, Context, Findings, Reader, Severity};

const TEXT: &str = "/dev/mmcblk0p2 / ext4 defaults 0 1
tmpfs /tmp tmpfs defaults 0 0
/dev/mmcblk1p1 /srv/card ext4 nofail 0 0
//192.0.2.20/records /mnt/records cifs username=gateway,password=not-a-real-one 0 0
";

fn main() {
    // The text does not say that this device is a card.
    let removable: [&[u8]; 1] = [b"/dev/mmcblk1p1"];
    let context = Context::new(Reader::BusyBox).with_removable(&removable);
    let findings: Findings<32> = audit(TEXT.as_bytes(), &context);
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
