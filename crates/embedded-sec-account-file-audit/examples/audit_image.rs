//! Audits three short synthetic files. A real tool would read `etc/passwd`,
//! `etc/shadow` and `etc/group` from the unpacked image.

use embedded_sec_account_file_audit::{
    audit_account_files, AccountFiles, FileInput, FileOrigin, Severity,
};

const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/sh\n\
    daemon:x:1:1:daemon:/usr/sbin:/bin/false\n\
    factory::0:0:test account:/:/bin/sh\n";

const GROUP: &[u8] = b"root:x:0:\ndaemon:x:1:\n";

fn main() {
    // Not the hash of a password: one repeated character.
    let shadow = format!(
        "root:$1${}${}:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n",
        "z".repeat(8),
        "z".repeat(22)
    );
    let files = AccountFiles::new(
        FileInput::Supplied(PASSWD),
        FileInput::Supplied(shadow.as_bytes()),
        FileInput::Supplied(GROUP),
    );

    let report = audit_account_files::<64>(&files, FileOrigin::ReleasedImage);
    for finding in report.iter() {
        println!("{finding}");
    }
    if report.dropped() > 0 {
        println!("{} more findings", report.dropped());
    }
    if report.highest_severity() >= Some(Severity::Medium) {
        println!("Do not release this image before the findings are resolved.");
    }
}
