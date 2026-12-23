//! Audits two short synthetic files. A real tool would read `etc/inittab` and
//! `etc/inetd.conf` from the unpacked image.

use embedded_sec_init_service_audit::{
    audit_init_files, FileInput, ImagePurpose, InitFiles, Severity,
};

const INITTAB: &[u8] = b"::sysinit:/etc/init.d/rcS\n\
    ttyS0::askfirst:-/bin/sh\n\
    ::shutdown:/bin/umount -a -r\n";

const INETD_CONF: &[u8] = b"telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n";

fn main() {
    let files = InitFiles::new(
        FileInput::Supplied(INITTAB),
        FileInput::Supplied(INETD_CONF),
    );

    let report = audit_init_files::<64>(&files, ImagePurpose::Release);
    for finding in report.iter() {
        println!("{finding}");
    }
    if report.dropped() > 0 {
        println!("{} more findings", report.dropped());
    }
    if report.highest_severity() >= Some(Severity::Medium) {
        println!("Look at these lines before the release. Decide first how you will get in.");
    }
}
