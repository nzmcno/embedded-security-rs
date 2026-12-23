//! Audits `exports` and `nfs.conf` of a recorder together.
//!
//! A real program reads the texts from the files.

use embedded_sec_nfs_exports_audit::{
    audit_files, Findings, Setup, Severity, SourceFile, Version,
};

const EXPORTS: &str = "\
/srv/records 192.168.1.20(rw,sync)
/srv/records/public 192.168.1.0/24 (ro)
";

const CONF: &str = "\
[nfsd]
vers3=n
udp=n
";

fn main() {
    let files = [
        SourceFile::exports("/etc/exports", EXPORTS.as_bytes()),
        SourceFile::nfs_conf("/etc/nfs.conf", CONF.as_bytes()),
    ];
    // Checked on the device: a partition is mounted on `/srv/records`.
    let setup = Setup::new()
        .with_version(Version::new(2, 8, 3))
        .with_file_system_roots(&["/srv/records"]);
    let findings: Findings<32> = audit_files(&files, &setup);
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
