#![no_main]

//! Audits up to two files, separated by a 0xFF byte in the input, and checks that
//! the report agrees with the visitor.

use embedded_sec_init_service_audit::{
    audit_init_files, visit_findings, FileInput, ImagePurpose, InitFiles,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(2, |&byte| byte == 0xFF);
    let mut next = || parts.next().map_or(FileInput::Absent, FileInput::Supplied);
    let files = InitFiles::new(next(), next());

    for purpose in [ImagePurpose::Release, ImagePurpose::Development] {
        let mut count = 0usize;
        let mut highest = None;
        visit_findings(&files, purpose, |finding| {
            assert_ne!(finding.line, Some(0));
            assert!(finding.to_string().contains("ISA-"));
            count += 1;
            highest = highest.max(Some(finding.severity));
        });

        let report = audit_init_files::<16>(&files, purpose);
        assert_eq!(report.len() + report.dropped(), count);
        assert_eq!(report.highest_severity(), highest);
    }
});
