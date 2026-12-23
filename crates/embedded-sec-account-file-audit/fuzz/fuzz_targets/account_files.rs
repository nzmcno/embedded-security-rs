#![no_main]

//! Audits up to three files, separated by 0xFF bytes in the input, and checks
//! that the report agrees with the visitor.

use embedded_sec_account_file_audit::{
    audit_account_files, visit_findings, AccountFiles, FileInput, FileOrigin,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(3, |&byte| byte == 0xFF);
    let mut next = || parts.next().map_or(FileInput::Absent, FileInput::Supplied);
    let files = AccountFiles::new(next(), next(), next());

    for origin in [FileOrigin::ReleasedImage, FileOrigin::SingleDevice] {
        let mut count = 0usize;
        let mut highest = None;
        visit_findings(&files, origin, |finding| {
            assert_ne!(finding.line, Some(0));
            assert!(finding.to_string().contains("AFA-"));
            count += 1;
            highest = highest.max(Some(finding.severity));
        });

        let report = audit_account_files::<16>(&files, origin);
        assert_eq!(report.len() + report.dropped(), count);
        assert_eq!(report.highest_severity(), highest);
    }
});
