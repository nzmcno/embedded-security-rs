#![no_main]

//! Audits a text and checks lines, counts and severities. The part behind the
//! first NUL byte is the text of a secrets file.

use embedded_sec_rsyncd_config_audit::{audit, Policy, SecretsText, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let end = input.iter().position(|byte| *byte == 0).unwrap_or(input.len());
    let (config, secrets) = input.split_at(end);
    let secrets = secrets.get(1..).unwrap_or_default();
    let files = [SecretsText::new("/etc/rsyncd.secrets", secrets)];
    let lines = |text: &[u8]| text.split(|byte| *byte == b'\n').count();

    let unknown = Policy::new().with_public_modules(&["mirror"]);
    let current = unknown.with_version(Version::new(3, 5, 2));
    for policy in [unknown, current] {
        let findings = audit::<256>(config, &files, &policy);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            assert!(finding.count > 0);
            let text = if finding.secrets.is_some() { secrets } else { config };
            if let Some(line) = finding.line {
                assert!((1..=lines(text)).contains(&(line as usize)));
            }
        }
        let few = audit::<1>(config, &files, &policy);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
