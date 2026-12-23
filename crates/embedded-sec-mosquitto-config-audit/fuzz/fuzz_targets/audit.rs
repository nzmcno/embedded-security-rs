#![no_main]

//! Splits the input into the two texts, audits them for every version and compares
//! some results with a simple reading of the lines.

use embedded_sec_mosquitto_config_audit::{audit, FindingKind, Source, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], Option<&[u8]>)| {
    let (config, acl) = input;
    let count = |text: &[u8]| text.split(|byte| *byte == b'\n').count();
    for version in [Version::Unknown, Version::V1_6, Version::V2_0, Version::V2_1] {
        let findings = audit::<4, 256>(config, acl, version);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            let lines = match finding.location.source() {
                Source::Config => count(config),
                Source::Acl => count(acl.unwrap_or_default()),
            };
            assert!(finding.location.line().unwrap_or(1) as usize <= lines);
        }
        if findings.dropped() == 0 {
            let has_nul = config.contains(&0) || acl.is_some_and(|acl| acl.contains(&0));
            assert_eq!(findings.contains(FindingKind::NulByte), has_nul);
        }

        let few = audit::<4, 1>(config, acl, version);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
