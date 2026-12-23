#![no_main]

//! Audits up to three files, separated by a 0xFF byte in the input, as both types
//! of unit, and checks that the report agrees with the visitor.

use embedded_sec_systemd_unit_audit::{
    audit_unit, visit_findings, Activation, ImagePurpose, Unit, UnitKind,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let files: Vec<&[u8]> = data.splitn(3, |&byte| byte == 0xFF).collect();
    for kind in [UnitKind::Service, UnitKind::Socket] {
        let unit = Unit::new(kind, &files, Activation::Unknown);
        let mut count = 0usize;
        let mut highest = None;
        let protections = visit_findings(&unit, ImagePurpose::Release, |finding| {
            assert_ne!(finding.line, Some(0));
            assert!(finding.file.map_or(true, |file| file < files.len()));
            assert!(finding.to_string().contains("SUA-"));
            count += 1;
            highest = highest.max(Some(finding.severity));
        });

        let report = audit_unit::<16>(&unit, ImagePurpose::Release);
        assert_eq!(report.len() + report.dropped(), count);
        assert_eq!(report.highest_severity(), highest);
        assert_eq!(report.protections(), &protections);
    }
});
