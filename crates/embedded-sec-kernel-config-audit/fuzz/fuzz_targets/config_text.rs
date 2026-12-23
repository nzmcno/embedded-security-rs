#![no_main]

//! Audits arbitrary text and checks that the report agrees with the visitor.

use embedded_sec_kernel_config_audit::{
    audit_config, visit_findings, visit_options, Context, DeviceStage,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for stage in [DeviceStage::Unknown, DeviceStage::Development] {
        let context = Context::new().with_stage(stage);
        let mut count = 0usize;
        let mut highest = None;
        let facts = visit_findings(data, &context, |finding| {
            assert_ne!(finding.line, Some(0));
            assert!(finding.to_string().contains("KCA-"));
            count += 1;
            highest = highest.max(Some(finding.severity));
        });

        let report = audit_config::<16>(data, &context);
        assert_eq!(report.len() + report.dropped(), count);
        assert_eq!(report.highest_severity(), highest);
        assert_eq!(report.facts(), facts);
        assert_eq!(visit_options(data, &context, |_| {}), facts);
    }
});
