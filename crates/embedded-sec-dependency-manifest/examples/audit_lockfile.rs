//! Audits a synthetic `Cargo.lock` and a synthetic license list.
//! Authored, not executed.

use embedded_sec_dependency_manifest::{
    audit_licenses, audit_lock, FindingBuffer, LicensePolicy, LockLimits, LockPolicy,
    PackageLicense, PackageTable, SpdxLimits,
};

const LOCK: &[u8] = b"version = 4

[[package]]
name = \"demo-firmware\"
version = \"0.1.0\"
dependencies = [\"demo-hal\"]

[[package]]
name = \"demo-hal\"
version = \"0.2.0\"
source = \"git+https://example.invalid/demo-hal#0000000\"
";

fn main() {
    let mut table: PackageTable<'_, 32> = PackageTable::new();
    if let Err(e) = table.load(LOCK, &LockLimits::DEFAULT) {
        eprintln!("{e}");
        return;
    }
    let mut findings: FindingBuffer<'_, 16> = FindingBuffer::new();
    let summary = audit_lock(table.packages(), &LockPolicy::DEFAULT.with_report_local(true), &mut findings);
    println!("lock: {} packages, {} findings", summary.packages, summary.findings);
    for f in findings.as_slice() {
        println!(
            "{} {} {} {}",
            f.severity,
            f.kind,
            String::from_utf8_lossy(f.package),
            String::from_utf8_lossy(f.version)
        );
    }

    let allow: &[&[u8]] = &[b"MIT", b"Apache-2.0"];
    let policy = LicensePolicy::new(allow, &[]);
    let items = [
        PackageLicense::new(b"demo-firmware", b"0.1.0", Some(&b"MIT OR Apache-2.0"[..])),
        PackageLicense::new(b"demo-hal", b"0.2.0", Some(&b"GPL-2.0-or-later"[..])),
    ];
    let mut findings: FindingBuffer<'_, 16> = FindingBuffer::new();
    let summary = audit_licenses(&items, &policy, &SpdxLimits::DEFAULT, &mut findings);
    println!("licenses: {} packages, {} findings", summary.packages, summary.findings);
    for f in findings.as_slice() {
        println!("{} {} {}", f.severity, f.kind, String::from_utf8_lossy(f.package));
    }
}
