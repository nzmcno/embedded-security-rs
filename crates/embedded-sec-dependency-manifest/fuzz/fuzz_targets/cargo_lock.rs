#![no_main]

use embedded_sec_dependency_manifest::{
    audit_lock, FindingBuffer, LockLimits, LockPolicy, LockReader, PackageTable,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Streaming reader: must terminate and fuse after an error.
    let mut reader = LockReader::new(data, LockLimits::DEFAULT);
    let mut errors = 0u32;
    for item in &mut reader {
        if item.is_err() {
            errors += 1;
        }
    }
    assert!(errors <= 1);
    assert!(reader.next().is_none());

    // Table + audit with small limits.
    let limits = LockLimits::new(256, 4096, 64, 64);
    let mut table: PackageTable<'_, 64> = PackageTable::new();
    let _ = table.load(data, &limits);
    let mut findings: FindingBuffer<'_, 32> = FindingBuffer::new();
    let summary = audit_lock(table.packages(), &LockPolicy::DEFAULT.with_report_local(true), &mut findings);
    assert_eq!(summary.packages, table.len());
    assert_eq!(summary.findings, findings.as_slice().len() + findings.dropped());
});
