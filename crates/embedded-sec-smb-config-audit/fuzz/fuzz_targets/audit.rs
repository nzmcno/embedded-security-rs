#![no_main]

//! Audits a text for both programs and checks lines, counts and severities.

use embedded_sec_smb_config_audit::{audit, FindingKind, Policy, Program, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let named = |program| Policy::new(program, &["wan0", "ppp*", "192.0.2.1"], &["br-lan"]);
    let policies = [
        named(Program::Samba(None)),
        named(Program::Samba(Some(Version::new(4, 25, 0)))).with_firewall(),
        Policy::new(Program::Ksmbd(None), &[], &[]),
        named(Program::Ksmbd(Some(Version::new(3, 5, 8)))),
    ];
    let lines = text.split(|byte| *byte == b'\n').count();
    for policy in policies {
        let findings = audit::<256>(text, &policy);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            assert!(finding.count > 0);
            for line in [finding.line, finding.share, finding.related]
                .into_iter()
                .flatten()
            {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        if findings.contains(FindingKind::Utf16) == Some(false) {
            let has_nul = text.contains(&0);
            if let Some(is_reported) = findings.contains(FindingKind::NulByte) {
                assert_eq!(is_reported, has_nul);
            }
        }

        let few = audit::<1>(text, &policy);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
