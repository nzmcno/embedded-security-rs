#![no_main]

//! Audits up to two files, separated by a 0xFF byte in the input, and checks that the report
//! agrees with the visitor.

use embedded_sec_sysctl_config_audit::{
    audit_sysctl, visit_findings, ConfigFile, DeviceRole, Place, Severity, Tool,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(2, |&byte| byte == 0xFF);
    let mut next = || parts.next().unwrap_or(&[]);
    let files = [
        ConfigFile::new(Place::UsrLib, b"50-a.conf", next()),
        ConfigFile::new(Place::Etc, b"10-b.conf", next()),
    ];

    for tool in [
        Tool::ProcpsLoad,
        Tool::ProcpsSystem,
        Tool::BusyBoxLoad,
        Tool::SystemdSysctl,
        Tool::Unknown,
    ] {
        for role in [DeviceRole::Router, DeviceRole::Host, DeviceRole::Unknown] {
            let mut count = 0usize;
            let mut highest: Option<Severity> = None;
            let missing = visit_findings(&files, tool, role, |finding| {
                assert_ne!(finding.line, Some(0));
                assert!(finding.to_string().contains("SCA-"));
                count += 1;
                highest = highest.max(Some(finding.severity));
            });

            let report = audit_sysctl::<16>(&files, tool, role);
            assert_eq!(report.len() + report.dropped(), count);
            assert_eq!(report.highest_severity(), highest);
            assert_eq!(report.missing(), missing);
        }
    }
});
